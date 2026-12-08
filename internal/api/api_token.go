package api

import (
	"context"

	"github.com/polygonid/sh-id-platform/internal/log"
)

// CreateAPIToken exchanges the basic auth login for an API token. The auth middleware has checked the login already:
// this endpoint declares only basicAuth in the api spec.
func (s *Server) CreateAPIToken(ctx context.Context, _ CreateAPITokenRequestObject) (CreateAPITokenResponseObject, error) {
	if s.apiTokens == nil {
		return CreateAPIToken400JSONResponse{N400JSONResponse{Message: "the API runs with ISSUER_INSECURE_MODE=true: it needs no authentication and issues no tokens"}}, nil
	}
	token, expiresAt, err := s.apiTokens.Issue()
	if err != nil {
		log.Error(ctx, "issuing api token", "err", err)
		return CreateAPIToken500JSONResponse{N500JSONResponse{Message: "can not issue an api token"}}, nil
	}
	return CreateAPIToken200JSONResponse{Token: token, ExpiresAt: expiresAt}, nil
}

// RevokeAPIToken revokes an API token, so that the auth middleware rejects it from then on: the UI does this when the
// user logs out. A token that the API rejects already needs no revoking: this succeeds for it too.
func (s *Server) RevokeAPIToken(ctx context.Context, request RevokeAPITokenRequestObject) (RevokeAPITokenResponseObject, error) {
	if s.apiTokens == nil {
		return RevokeAPIToken400JSONResponse{N400JSONResponse{Message: "the API runs with ISSUER_INSECURE_MODE=true: it needs no authentication and has no tokens to revoke"}}, nil
	}
	if request.Body == nil || request.Body.Token == "" {
		return RevokeAPIToken400JSONResponse{N400JSONResponse{Message: "token is required"}}, nil
	}
	if err := s.apiTokens.Revoke(ctx, request.Body.Token); err != nil {
		log.Error(ctx, "revoking api token", "err", err)
		return RevokeAPIToken500JSONResponse{N500JSONResponse{Message: "can not revoke the api token"}}, nil
	}
	return RevokeAPIToken200JSONResponse{Message: "api token revoked"}, nil
}
