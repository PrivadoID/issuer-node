package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
	}, "https://testing.env", cachex).Issue()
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

func TestServer_RevokeAPIToken(t *testing.T) {
	server := newTestServer(t, nil)
	handler := getHandler(context.Background(), server)

	send := func(t *testing.T, method, url, authorization, body string) *httptest.ResponseRecorder {
		t.Helper()
		req, err := http.NewRequest(method, url, strings.NewReader(body))
		require.NoError(t, err)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}
	// useToken calls an endpoint that accepts API tokens and returns the status.
	useToken := func(t *testing.T, token string) int {
		t.Helper()
		return send(t, http.MethodGet, "/v2/supported-networks", "Bearer "+token, "").Code
	}
	revoke := func(t *testing.T, authorization, token string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(RevokeAPITokenRequest{Token: token})
		require.NoError(t, err)
		return send(t, http.MethodPost, "/v2/auth/token/revoke", authorization, string(body))
	}
	newToken := func(t *testing.T) string {
		t.Helper()
		token, _, err := testAPITokens().Issue()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, useToken(t, token))
		return token
	}

	t.Run("logout: a token revokes itself", func(t *testing.T) {
		token := newToken(t)
		other := newToken(t)

		assert.Equal(t, http.StatusOK, revoke(t, "Bearer "+token, token).Code)

		assert.Equal(t, http.StatusUnauthorized, useToken(t, token))
		assert.Equal(t, http.StatusOK, useToken(t, other), "the other tokens stay valid")
	})

	t.Run("the login revokes a token", func(t *testing.T) {
		token := newToken(t)

		assert.Equal(t, http.StatusOK, revoke(t, "Basic "+basicAuth(authOk()), token).Code)

		assert.Equal(t, http.StatusUnauthorized, useToken(t, token))
	})

	t.Run("an unusable token: nothing to revoke", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, revoke(t, "Basic "+basicAuth(authOk()), "garbage").Code)
	})

	t.Run("no auth", func(t *testing.T) {
		token := newToken(t)

		assert.Equal(t, http.StatusUnauthorized, revoke(t, "", token).Code)

		assert.Equal(t, http.StatusOK, useToken(t, token))
	})

	t.Run("no token", func(t *testing.T) {
		rr := send(t, http.MethodPost, "/v2/auth/token/revoke", "Basic "+basicAuth(authOk()), `{}`)
		assert.Equal(t, http.StatusBadRequest, rr.Code)
	})

	t.Run("insecure mode revokes nothing", func(t *testing.T) {
		resp, err := (&Server{}).RevokeAPIToken(context.Background(), RevokeAPITokenRequestObject{Body: &RevokeAPITokenJSONRequestBody{Token: "token"}})
		require.NoError(t, err)
		assert.IsType(t, RevokeAPIToken400JSONResponse{}, resp)
	})
}

func basicAuth(user, password string) string {
	req := http.Request{Header: http.Header{}}
	req.SetBasicAuth(user, password)
	return strings.TrimPrefix(req.Header.Get("Authorization"), "Basic ")
}
