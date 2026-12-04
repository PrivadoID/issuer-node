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
