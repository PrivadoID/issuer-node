package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/polygonid/sh-id-platform/internal/apitoken"
	apiErrors "github.com/polygonid/sh-id-platform/internal/errors"
	"github.com/polygonid/sh-id-platform/internal/log"
)

// LogMiddleware returns a middleware that adds general log configuration to each context request
func LogMiddleware(ctx context.Context) StrictMiddlewareFunc {
	return func(f StrictHandlerFunc, operationID string) StrictHandlerFunc {
		return func(ctxReq context.Context, w http.ResponseWriter, r *http.Request, args interface{}) (interface{}, error) {
			if reqID := middleware.GetReqID(ctxReq); reqID != "" {
				log.With("req-id", reqID)
			}
			return f(ctx, w, r, args)
		}
	}
}

// AuthMiddleware protects the endpoints that declare basicAuth or bearerAuth in the api spec. oapi-codegen puts
// BasicAuthScopes and BearerAuthScopes in the request context for the security schemes an endpoint declares, so each
// endpoint accepts what the spec says:
//   - basic auth: the login user / pass (ISSUER_API_AUTH_USER / ISSUER_API_AUTH_PASSWORD);
//   - bearer auth: an API token issued by tokens (see POST /v2/auth/token).
//
// POST /v2/auth/token declares only basicAuth, so a token can not be used to get a new one.
func AuthMiddleware(ctx context.Context, user, pass string, tokens *apitoken.Manager) StrictMiddlewareFunc {
	return func(f StrictHandlerFunc, operationID string) StrictHandlerFunc {
		return func(ctxReq context.Context, w http.ResponseWriter, r *http.Request, args interface{}) (interface{}, error) {
			basicAllowed := ctxReq.Value(BasicAuthScopes) != nil
			bearerAllowed := ctxReq.Value(BearerAuthScopes) != nil
			if (basicAllowed || bearerAllowed) && !authorized(ctxReq, r, basicAllowed, bearerAllowed, user, pass, tokens) {
				return nil, apiErrors.AuthError{Err: errors.New("unauthorized")}
			}
			return f(ctx, w, r, args)
		}
	}
}

// authorized fails closed: without configured credentials, nobody gets in. Insecure mode does not install the
// middleware at all.
func authorized(ctx context.Context, r *http.Request, basicAllowed, bearerAllowed bool, user, pass string, tokens *apitoken.Manager) bool {
	if userReq, passReq, ok := r.BasicAuth(); ok {
		if !basicAllowed || user == "" || pass == "" {
			return false
		}
		return subtle.ConstantTimeCompare([]byte(user), []byte(userReq)) == 1 && subtle.ConstantTimeCompare([]byte(pass), []byte(passReq)) == 1
	}
	if token, ok := bearerToken(r); ok {
		if !bearerAllowed || tokens == nil {
			return false
		}
		if err := tokens.Verify(ctx, token); err != nil {
			log.Debug(ctx, "api token rejected", "err", err)
			return false
		}
		return true
	}
	return false
}

// bearerToken returns the token of an `Authorization: Bearer <token>` header. The scheme is case-insensitive.
func bearerToken(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	return token, true
}
