// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethods

import (
	"context"
	stderrors "errors"

	"github.com/paktek123/hadd/internal/auth/saml/samlhttp"
	"github.com/paktek123/hadd/internal/auth/saml/samllogin"
	"github.com/paktek123/hadd/internal/auth/saml/samlstore"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"
)

// WithSamlLogin returns the service with SAML login. Without it a SAML auth
// method cannot be authenticated with.
func (s Service) WithSamlLogin(h *samlhttp.Handler) Service {
	s.samlLogin = h
	return s
}

// samlScope returns the scope of a SAML auth method.
func (s Service) samlScope(ctx context.Context, id string) (string, error) {
	const op = "authmethods.(Service).samlScope"
	if s.samlLogin == nil {
		return "", handlers.NotFoundError()
	}
	scopeId, err := s.samlLogin.ScopeOf(ctx, id)
	switch {
	case stderrors.Is(err, samlstore.ErrNotFound):
		return "", handlers.NotFoundError()
	case err != nil:
		return "", errors.Wrap(ctx, err, op)
	}
	return scopeId, nil
}

func validateAuthenticateSamlRequest(req *pbs.AuthenticateRequest) error {
	bad := map[string]string{}
	switch req.GetCommand() {
	case startCommand:
	case tokenCommand:
		if req.GetAttributes().GetFields()["token_id"].GetStringValue() == "" {
			bad["attributes.token_id"] = "This is a required field."
		}
	default:
		bad[commandField] = "Invalid command for this auth method type."
	}
	if len(bad) > 0 {
		return handlers.InvalidArgumentErrorf("Invalid fields provided in request.", bad)
	}
	return nil
}

// authenticateSaml starts a login, or returns the token of one the user has
// confirmed in the browser.
func (s Service) authenticateSaml(ctx context.Context, req *pbs.AuthenticateRequest, authResults *auth.VerifyResults) (*pbs.AuthenticateResponse, error) {
	const op = "authmethods.(Service).authenticateSaml"
	var attrs map[string]any
	switch req.GetCommand() {
	case startCommand:
		info, ok := event.RequestInfoFromContext(ctx)
		if !ok || info.ClientIp == "" {
			return nil, errors.New(ctx, errors.Internal, op, "missing client address")
		}
		started, err := s.samlLogin.Begin(ctx, req.GetAuthMethodId(), info.ClientIp)
		switch {
		case stderrors.Is(err, samllogin.ErrRefused):
			return nil, handlers.ApiErrorWithCodeAndMessage(codes.FailedPrecondition, "Cannot start authentication against an inactive SAML auth method")
		case err != nil:
			return nil, errors.Wrap(ctx, err, op)
		}
		attrs = map[string]any{"auth_url": started.URL, "token_id": started.PollToken, "code": started.Code}
	default:
		tok, err := s.samlLogin.Poll(ctx, req.GetAuthMethodId(), req.GetAttributes().GetFields()["token_id"].GetStringValue())
		if err != nil {
			// The cause says nothing the caller may learn.
			event.WriteError(ctx, op, err)
			return nil, handlers.ForbiddenError()
		}
		if tok != nil {
			apiToken, err := s.ConvertInternalAuthTokenToApiAuthToken(ctx, tok)
			if err != nil {
				return nil, errors.Wrap(ctx, err, op)
			}
			return s.convertToAuthenticateResponse(ctx, req, authResults, apiToken)
		}
		attrs = map[string]any{"status": "unknown"}
	}
	out, err := structpb.NewStruct(attrs)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return &pbs.AuthenticateResponse{
		Command: req.GetCommand(),
		Attrs:   &pbs.AuthenticateResponse_Attributes{Attributes: out},
	}, nil
}
