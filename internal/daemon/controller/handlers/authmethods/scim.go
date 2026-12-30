// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethods

import (
	"context"
	stderrors "errors"
	"time"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/auth/ldap"
	"github.com/paktek123/hadd/internal/auth/oidc"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/errors"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/scim/scimstore"
	"github.com/paktek123/hadd/internal/types/action"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const defaultScimTokenLifetime = 90 * 24 * time.Hour

// WithScim returns the service with SCIM token management. url is the address
// the controller serves SCIM at, empty when it does not.
func (s Service) WithScim(store *scimstore.Repository, url string) Service {
	s.scimStore, s.scimURL = store, url
	return s
}

// scimScope authorizes a SCIM token action on an auth method and returns the
// scope of the method.
func (s Service) scimScope(ctx context.Context, id string, a action.Type) (string, error) {
	const op = "authmethods.(Service).scimScope"
	switch globals.ResourceInfoFromPrefix(id).Subtype {
	case oidc.Subtype, ldap.Subtype:
	default:
		return "", handlers.InvalidArgumentErrorf("Error in provided request.",
			map[string]string{globals.IdField: "Must be the id of an OIDC or LDAP auth method."})
	}
	authResults := s.authResult(ctx, id, a, false)
	if authResults.Error != nil {
		return "", authResults.Error
	}
	if s.scimStore == nil {
		return "", errors.New(ctx, errors.Internal, op, "SCIM storage is not set up")
	}
	return authResults.Scope.GetId(), nil
}

// CreateScimToken implements the interface pbs.AuthMethodServiceServer.
func (s Service) CreateScimToken(ctx context.Context, req *pbs.CreateScimTokenRequest) (*pbs.CreateScimTokenResponse, error) {
	const op = "authmethods.(Service).CreateScimToken"
	lifetime := time.Duration(req.GetLifetimeSeconds()) * time.Second
	switch {
	case lifetime == 0:
		lifetime = defaultScimTokenLifetime
	case lifetime > scimstore.MaxTokenLifetime:
		return nil, handlers.InvalidArgumentErrorf("Error in provided request.",
			map[string]string{"lifetime_seconds": "Must be at most 365 days."})
	}
	scopeId, err := s.scimScope(ctx, req.GetId(), action.CreateScimToken)
	if err != nil {
		return nil, err
	}
	if s.scimURL == "" {
		// A token nothing accepts would look like provisioning is set up.
		return nil, handlers.ApiErrorWithCodeAndMessage(codes.FailedPrecondition,
			"SCIM is not served: set scim_public_url in the controller configuration.")
	}
	sourceId, err := s.scimStore.EnsureSource(ctx, scopeId, req.GetId())
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	tokenId, token, err := s.scimStore.CreateToken(ctx, sourceId, lifetime)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	tokens, err := s.scimStore.ListTokens(ctx, sourceId)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	out := &pbs.CreateScimTokenResponse{TokenId: tokenId, Token: token, BaseUrl: s.scimBaseURL(sourceId)}
	for _, t := range tokens {
		if t.PublicId == tokenId {
			out.ExpirationTime = timestamppb.New(t.ExpirationTime)
		}
	}
	return out, nil
}

// ListScimTokens implements the interface pbs.AuthMethodServiceServer.
func (s Service) ListScimTokens(ctx context.Context, req *pbs.ListScimTokensRequest) (*pbs.ListScimTokensResponse, error) {
	const op = "authmethods.(Service).ListScimTokens"
	scopeId, err := s.scimScope(ctx, req.GetId(), action.ListScimTokens)
	if err != nil {
		return nil, err
	}
	sourceId, err := s.scimStore.SourceFor(ctx, scopeId, req.GetId())
	switch {
	case stderrors.Is(err, scimstore.ErrNotFound):
		return &pbs.ListScimTokensResponse{}, nil
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	}
	tokens, err := s.scimStore.ListTokens(ctx, sourceId)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	require, err := s.scimStore.RequiresProvisionedUsers(ctx, scopeId, req.GetId())
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	out := &pbs.ListScimTokensResponse{BaseUrl: s.scimBaseURL(sourceId), RequireProvisionedUsers: require}
	for _, t := range tokens {
		item := &pbs.ScimToken{
			Id:             t.PublicId,
			CreatedTime:    timestamppb.New(t.CreateTime),
			ExpirationTime: timestamppb.New(t.ExpirationTime),
		}
		if !t.RevokedTime.IsZero() {
			item.RevokedTime = timestamppb.New(t.RevokedTime)
		}
		out.Tokens = append(out.Tokens, item)
	}
	return out, nil
}

// RevokeScimToken implements the interface pbs.AuthMethodServiceServer. It
// works whether or not this controller serves SCIM.
func (s Service) RevokeScimToken(ctx context.Context, req *pbs.RevokeScimTokenRequest) (*pbs.RevokeScimTokenResponse, error) {
	const op = "authmethods.(Service).RevokeScimToken"
	if req.GetTokenId() == "" {
		return nil, handlers.InvalidArgumentErrorf("Error in provided request.",
			map[string]string{"token_id": "This field is required."})
	}
	scopeId, err := s.scimScope(ctx, req.GetId(), action.RevokeScimToken)
	if err != nil {
		return nil, err
	}
	sourceId, err := s.scimStore.SourceFor(ctx, scopeId, req.GetId())
	if err == nil {
		err = s.scimStore.RevokeToken(ctx, sourceId, req.GetTokenId())
	}
	switch {
	case stderrors.Is(err, scimstore.ErrNotFound):
		return nil, handlers.NotFoundErrorf("The auth method has no unrevoked SCIM token with that id.")
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	}
	return &pbs.RevokeScimTokenResponse{}, nil
}

// UpdateScimSource implements the interface pbs.AuthMethodServiceServer. It
// works whether or not this controller serves SCIM, and before the first token,
// so that the refusal can be turned off without locking anyone out.
func (s Service) UpdateScimSource(ctx context.Context, req *pbs.UpdateScimSourceRequest) (*pbs.UpdateScimSourceResponse, error) {
	const op = "authmethods.(Service).UpdateScimSource"
	if req.GetRequireProvisionedUsers() == nil {
		return nil, handlers.InvalidArgumentErrorf("Error in provided request.",
			map[string]string{"require_provisioned_users": "This field is required."})
	}
	require := req.GetRequireProvisionedUsers().GetValue()
	scopeId, err := s.scimScope(ctx, req.GetId(), action.UpdateScimSource)
	if err != nil {
		return nil, err
	}
	sourceId, err := s.scimStore.EnsureSource(ctx, scopeId, req.GetId())
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if err := s.scimStore.SetRequireProvisionedUsers(ctx, sourceId, require); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return &pbs.UpdateScimSourceResponse{RequireProvisionedUsers: require}, nil
}

func (s Service) scimBaseURL(sourceId string) string {
	if s.scimURL == "" {
		return ""
	}
	return s.scimURL + "/scim/v2/" + sourceId
}
