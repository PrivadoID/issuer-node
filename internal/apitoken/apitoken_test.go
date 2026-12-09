package apitoken

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/polygonid/sh-id-platform/internal/cache"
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
	return newManagerWith(auth, issuer, now, cache.NewMemoryCache())
}

func newManagerWith(auth config.HTTPBasicAuth, issuer string, now time.Time, revocations RevocationList) *Manager {
	m := New(auth, issuer, revocations)
	m.now = func() time.Time { return now }
	return m
}

func TestIssueAndVerify(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 10, 0, 0, 500, time.UTC)
	m := newManager(testAuth(), testIssuer, now)

	token, expiresAt, err := m.Issue()
	require.NoError(t, err)
	assert.Equal(t, time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC), expiresAt.UTC())
	require.NoError(t, m.Verify(ctx, token))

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
	ctx := context.Background()
	issuedAt := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	token, _, err := newManager(testAuth(), testIssuer, issuedAt).Issue()
	require.NoError(t, err)

	assert.NoError(t, newManager(testAuth(), testIssuer, issuedAt.Add(59*time.Minute)).Verify(ctx, token))
	assert.Error(t, newManager(testAuth(), testIssuer, issuedAt.Add(time.Hour+acceptableSkew+time.Second)).Verify(ctx, token))
	// Issued in the future: a clock gone wrong, or a forged iat.
	assert.Error(t, newManager(testAuth(), testIssuer, issuedAt.Add(-time.Hour)).Verify(ctx, token))
}

// The replica that verifies a token may not be the one that issued it, and their clocks may differ by up to
// acceptableSkew. jwx rejects a token exactly at the edge of the skew, hence the second inside it.
func TestVerifyToleratesClockSkew(t *testing.T) {
	ctx := context.Background()
	issuedAt := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	token, expiresAt, err := newManager(testAuth(), testIssuer, issuedAt).Issue()
	require.NoError(t, err)

	// A replica whose clock is behind sees the token issued in the future.
	assert.NoError(t, newManager(testAuth(), testIssuer, issuedAt.Add(-acceptableSkew+time.Second)).Verify(ctx, token))
	// A replica whose clock is ahead sees the token just expired.
	assert.NoError(t, newManager(testAuth(), testIssuer, expiresAt.Add(acceptableSkew-time.Second)).Verify(ctx, token))
}

func TestVerifyRejects(t *testing.T) {
	ctx := context.Background()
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
			assert.Error(t, verifier.Verify(ctx, token))
		})
	}

	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)

	t.Run("alg none", func(t *testing.T) {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
		assert.Error(t, m.Verify(ctx, header+"."+parts[1]+"."))
	})

	t.Run("tampered payload", func(t *testing.T) {
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		tampered := strings.Replace(string(payload), `"sub":"user"`, `"sub":"admin"`, 1)
		require.NotEqual(t, string(payload), tampered)
		assert.Error(t, m.Verify(ctx, parts[0]+"."+base64.RawURLEncoding.EncodeToString([]byte(tampered))+"."+parts[2]))
	})

	t.Run("no login fingerprint", func(t *testing.T) {
		unsigned, err := jwt.NewBuilder().Issuer(testIssuer).Subject("user").JwtID("id").IssuedAt(now).Expiration(now.Add(time.Hour)).Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(unsigned, jwt.WithKey(jwa.HS256(), []byte(testSecret)))
		require.NoError(t, err)
		assert.ErrorContains(t, m.Verify(ctx, string(signed)), "no login fingerprint")
	})

	t.Run("no token id", func(t *testing.T) {
		// A token without an ID could not be revoked, e.g. one issued before revocation existed.
		unsigned, err := jwt.NewBuilder().Issuer(testIssuer).Subject("user").IssuedAt(now).Expiration(now.Add(time.Hour)).Claim(loginFingerprintClaim, m.fingerprint).Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(unsigned, jwt.WithKey(jwa.HS256(), []byte(testSecret)))
		require.NoError(t, err)
		assert.Error(t, m.Verify(ctx, string(signed)))
	})

	t.Run("no exp", func(t *testing.T) {
		// Every other claim is there: the token is rejected for its missing exp alone.
		unsigned, err := jwt.NewBuilder().Issuer(testIssuer).Subject("user").JwtID("id").IssuedAt(now).Claim(loginFingerprintClaim, m.fingerprint).Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(unsigned, jwt.WithKey(jwa.HS256(), []byte(testSecret)))
		require.NoError(t, err)
		assert.ErrorContains(t, m.Verify(ctx, string(signed)), `"exp"`)
	})

	t.Run("garbage", func(t *testing.T) {
		assert.Error(t, m.Verify(ctx, ""))
		assert.Error(t, m.Verify(ctx, "not a token"))
	})
}

func TestRevoke(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	revocations := cache.NewMemoryCache()
	m := newManagerWith(testAuth(), testIssuer, now, revocations)
	token, _, err := m.Issue()
	require.NoError(t, err)
	// Issued in the same second for the same login: only its ID tells it apart from token.
	other, _, err := m.Issue()
	require.NoError(t, err)

	require.NoError(t, m.Revoke(ctx, token))

	assert.ErrorContains(t, m.Verify(ctx, token), "revoked")
	assert.NoError(t, m.Verify(ctx, other), "revoking a token must not revoke the others")
	replica := newManagerWith(testAuth(), testIssuer, now, revocations)
	assert.ErrorContains(t, replica.Verify(ctx, token), "revoked", "another API replica sharing the list")
	assert.NoError(t, m.Revoke(ctx, token), "revoking twice")
}

// recordingList is a revocation list that records the time to live of each entry, or fails.
type recordingList struct {
	ttls map[string]time.Duration
	err  error
}

func newRecordingList() *recordingList {
	return &recordingList{ttls: map[string]time.Duration{}}
}

func (l *recordingList) Set(_ context.Context, key string, _ any, ttl time.Duration) error {
	if l.err != nil {
		return l.err
	}
	l.ttls[key] = ttl
	return nil
}

// Exists fails on a done context, as go-redis and valkey-go do.
func (l *recordingList) Exists(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if l.err != nil {
		return false, l.err
	}
	_, ok := l.ttls[key]
	return ok, nil
}

// A lookup that fails must not count as "not revoked": the token is rejected with the list's error.
func TestVerifyFailsClosedWhenTheListFails(t *testing.T) {
	ctx := context.Background()
	list := newRecordingList()
	m := newManagerWith(testAuth(), testIssuer, time.Now(), list)
	token, _, err := m.Issue()
	require.NoError(t, err)

	list.err = errors.New("cache unavailable")
	assert.ErrorIs(t, m.Verify(ctx, token), list.err)
}

// A client that cancels its request makes the revocation lookup fail: a revoked token must not pass then.
func TestVerifyRejectsARevokedTokenOfACancelledRequest(t *testing.T) {
	list := newRecordingList()
	m := newManagerWith(testAuth(), testIssuer, time.Now(), list)
	token, _, err := m.Issue()
	require.NoError(t, err)
	require.NoError(t, m.Revoke(context.Background(), token))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.ErrorIs(t, m.Verify(ctx, token), context.Canceled)
}

func TestRevokeListsTheTokenUntilItExpires(t *testing.T) {
	ctx := context.Background()
	issuedAt := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	token, _, err := newManager(testAuth(), testIssuer, issuedAt).Issue()
	require.NoError(t, err)

	list := newRecordingList()
	require.NoError(t, newManagerWith(testAuth(), testIssuer, issuedAt.Add(20*time.Minute), list).Revoke(ctx, token))

	require.Len(t, list.ttls, 1)
	for _, ttl := range list.ttls {
		// The token expires at 11:00:00 and Verify accepts it until 11:00:30 (the clock skew it tolerates): 40m30s
		// after the revocation at 10:20:00. The entry must stay at least that long, and then go.
		assert.GreaterOrEqual(t, ttl, 40*time.Minute+30*time.Second)
		assert.LessOrEqual(t, ttl, 42*time.Minute)
	}
}

// The entry is counted down from the clock of the replica that revokes the token, while another replica, whose clock
// is up to acceptableSkew behind, may check the token. When the entry goes, that replica must already reject the
// token as expired: otherwise the revoked token works again until it expires there.
func TestRevokeOutlivesLaggingReplica(t *testing.T) {
	ctx := context.Background()
	issuedAt := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	token, _, err := newManager(testAuth(), testIssuer, issuedAt).Issue()
	require.NoError(t, err)

	revokedAt := issuedAt.Add(20 * time.Minute)
	list := newRecordingList()
	require.NoError(t, newManagerWith(testAuth(), testIssuer, revokedAt, list).Revoke(ctx, token))

	require.Len(t, list.ttls, 1)
	for _, ttl := range list.ttls {
		// The lagging replica's clock when the entry goes. Its own empty list: only the expiry can reject the token.
		lagging := newManager(testAuth(), testIssuer, revokedAt.Add(ttl).Add(-acceptableSkew))
		assert.Error(t, lagging.Verify(ctx, token))
	}
}

func TestRevokeIgnoresUnusableTokens(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	expired, _, err := newManager(testAuth(), testIssuer, now.Add(-2*time.Hour)).Issue()
	require.NoError(t, err)
	list := newRecordingList()
	m := newManagerWith(testAuth(), testIssuer, now, list)

	for name, token := range map[string]string{"expired": expired, "garbage": "not a token", "empty": ""} {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, m.Revoke(ctx, token))
		})
	}
	assert.Empty(t, list.ttls, "a token Verify rejects anyway needs no entry")
}

func TestRevokeReportsListFailure(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	list := newRecordingList()
	list.err = errors.New("cache unavailable")
	m := newManagerWith(testAuth(), testIssuer, now, list)
	token, _, err := m.Issue()
	require.NoError(t, err)

	assert.Error(t, m.Revoke(ctx, token))
}
