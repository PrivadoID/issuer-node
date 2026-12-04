package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/polygonid/sh-id-platform/internal/apitoken"
	"github.com/polygonid/sh-id-platform/internal/config"
)

func TestServer_CreateAPIToken(t *testing.T) {
	server := newTestServer(t, nil)
	handler := getHandler(context.Background(), server)

	createToken := func(t *testing.T, setAuth func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "/v2/auth/token", nil)
		require.NoError(t, err)
		setAuth(req)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}

	t.Run("no auth", func(t *testing.T) {
		rr := createToken(t, func(*http.Request) {})
		assert.Equal(t, http.StatusUnauthorized, rr.Code)
	})

	t.Run("wrong login", func(t *testing.T) {
		rr := createToken(t, func(r *http.Request) { r.SetBasicAuth("user", "wrong") })
		assert.Equal(t, http.StatusUnauthorized, rr.Code)
	})

	rr := createToken(t, func(r *http.Request) { r.SetBasicAuth(authOk()) })
	require.Equal(t, http.StatusOK, rr.Code)
	var response CreateAPIToken200JSONResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
	require.NotEmpty(t, response.Token)
	assert.WithinDuration(t, time.Now().Add(time.Hour), response.ExpiresAt, time.Minute)

	t.Run("a token can not get a new token", func(t *testing.T) {
		rr := createToken(t, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+response.Token) })
		assert.Equal(t, http.StatusUnauthorized, rr.Code)
	})

	t.Run("insecure mode issues no tokens", func(t *testing.T) {
		resp, err := (&Server{}).CreateAPIToken(context.Background(), CreateAPITokenRequestObject{})
		require.NoError(t, err)
		assert.IsType(t, CreateAPIToken400JSONResponse{}, resp)
	})
}

func TestAuthMiddleware_BearerToken(t *testing.T) {
	server := newTestServer(t, nil)
	handler := getHandler(context.Background(), server)

	token, _, err := testAPITokens().Issue()
	require.NoError(t, err)

	usr, _ := authOk()
	otherLoginToken, _, err := apitoken.New(config.HTTPBasicAuth{
		User:      usr,
		Password:  "old-password",
		JWTSecret: "0123456789abcdef0123456789abcdef",
		TokenTTL:  time.Hour,
	}, "https://testing.env").Issue()
	require.NoError(t, err)

	for _, tc := range []struct {
		name          string
		authorization string
		httpCode      int
	}{
		{name: "valid token", authorization: "Bearer " + token, httpCode: http.StatusOK},
		{name: "scheme is case-insensitive", authorization: "bearer " + token, httpCode: http.StatusOK},
		{name: "token for an old password", authorization: "Bearer " + otherLoginToken, httpCode: http.StatusUnauthorized},
		{name: "garbage token", authorization: "Bearer garbage", httpCode: http.StatusUnauthorized},
		{name: "empty token", authorization: "Bearer ", httpCode: http.StatusUnauthorized},
		{name: "unknown scheme", authorization: "Token " + token, httpCode: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, "/v2/supported-networks", nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", tc.authorization)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			assert.Equal(t, tc.httpCode, rr.Code)
		})
	}
}
