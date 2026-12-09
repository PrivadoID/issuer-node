package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/polygonid/sh-id-platform/internal/apitoken"
	"github.com/polygonid/sh-id-platform/internal/cache"
	"github.com/polygonid/sh-id-platform/internal/config"
	apiErrors "github.com/polygonid/sh-id-platform/internal/errors"
)

// stubNetworksServer answers GET /v2/supported-networks, the only endpoint TestAuthMiddleware_RevocationList calls. The
// other methods are not implemented: calling one panics.
type stubNetworksServer struct{ StrictServerInterface }

func (stubNetworksServer) GetSupportedNetworks(context.Context, GetSupportedNetworksRequestObject) (GetSupportedNetworksResponseObject, error) {
	return GetSupportedNetworks200JSONResponse{}, nil
}

// unreachableRevocationList can not be read, as an unreachable cache.
type unreachableRevocationList struct{}

var errUnreachableCache = errors.New("dial tcp 10.0.0.1:6379: connect: connection refused")

func (unreachableRevocationList) Set(context.Context, string, any, time.Duration) error {
	return errUnreachableCache
}

func (unreachableRevocationList) Exists(context.Context, string) (bool, error) {
	return false, errUnreachableCache
}

// The revocation list decides between 200 and 401 for a valid token. A lookup that fails is a 401 too, never a pass.
func TestAuthMiddleware_RevocationList(t *testing.T) {
	ctx := context.Background()
	auth := config.HTTPBasicAuth{User: "user", Password: "password", JWTSecret: "0123456789abcdef0123456789abcdef", TokenTTL: time.Hour}

	get := func(t *testing.T, tokens *apitoken.Manager, setAuth func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		handler := HandlerWithOptions(
			NewStrictHandlerWithOptions(
				stubNetworksServer{},
				[]StrictMiddlewareFunc{LogMiddleware(ctx), AuthMiddleware(ctx, auth.User, auth.Password, tokens)},
				StrictHTTPServerOptions{
					RequestErrorHandlerFunc:  apiErrors.RequestErrorHandlerFunc,
					ResponseErrorHandlerFunc: apiErrors.ResponseErrorHandlerFunc,
				},
			),
			ChiServerOptions{BaseRouter: chi.NewRouter(), ErrorHandlerFunc: ErrorHandlerFunc},
		)
		req, err := http.NewRequest(http.MethodGet, "/v2/supported-networks", nil)
		require.NoError(t, err)
		setAuth(req)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}
	bearer := func(token string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
	}

	t.Run("not revoked", func(t *testing.T) {
		tokens := apitoken.New(auth, "https://testing.env", cache.NewMemoryCache())
		token, _, err := tokens.Issue()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, get(t, tokens, bearer(token)).Code)
	})

	t.Run("revoked", func(t *testing.T) {
		tokens := apitoken.New(auth, "https://testing.env", cache.NewMemoryCache())
		token, _, err := tokens.Issue()
		require.NoError(t, err)
		require.NoError(t, tokens.Revoke(ctx, token))
		assert.Equal(t, http.StatusUnauthorized, get(t, tokens, bearer(token)).Code)
	})

	t.Run("revocation list unreachable", func(t *testing.T) {
		tokens := apitoken.New(auth, "https://testing.env", unreachableRevocationList{})
		token, _, err := tokens.Issue()
		require.NoError(t, err)

		assert.Equal(t, http.StatusUnauthorized, get(t, tokens, bearer(token)).Code)

		// Basic auth does not need the revocation list.
		assert.Equal(t, http.StatusOK, get(t, tokens, func(r *http.Request) { r.SetBasicAuth(auth.User, auth.Password) }).Code)
	})
}
