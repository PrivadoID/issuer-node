package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5/middleware"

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

// BasicAuthMiddleware returns a middleware that performs an http basic authorization for endpoints configured with
// basic auth in the api spec.
// In uses the BasicAuthScopes value in context to figure if and endpoint needs authorization or not, because this
// value is injected automatically by openapi when basic auth is selected
func BasicAuthMiddleware(ctx context.Context, user, pass string) StrictMiddlewareFunc {
	return func(f StrictHandlerFunc, operationID string) StrictHandlerFunc {
		return func(ctxReq context.Context, w http.ResponseWriter, r *http.Request, args interface{}) (interface{}, error) {
			if ctxReq.Value(BasicAuthScopes) != nil {
				// Fail closed: without configured credentials, nobody gets in. Insecure mode does not install this
				// middleware at all.
				if user == "" || pass == "" {
					return nil, apiErrors.AuthError{Err: errors.New("unauthorized")}
				}
				userReq, passReq, ok := r.BasicAuth()
				if !ok {
					return nil, apiErrors.AuthError{Err: errors.New("unauthorized")}
				}
				if subtle.ConstantTimeCompare([]byte(user), []byte(userReq)) != 1 || subtle.ConstantTimeCompare([]byte(pass), []byte(passReq)) != 1 {
					return nil, apiErrors.AuthError{Err: errors.New("unauthorized")}
				}
			}
			return f(ctx, w, r, args)
		}
	}
}
