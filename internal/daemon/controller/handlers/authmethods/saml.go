// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethods

import (
	"context"
	"encoding/pem"
	stderrors "errors"
	"fmt"
	"net/url"
	"strings"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/authmethods"
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/auth/saml/metadata"

	"github.com/paktek123/hadd/internal/auth/saml/samlhttp"
	"github.com/paktek123/hadd/internal/auth/saml/samllogin"
	"github.com/paktek123/hadd/internal/auth/saml/samlstore"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/types/action"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// WithSaml returns the service with SAML auth methods. Without it they cannot
// be managed or authenticated with.
func (s Service) WithSaml(h *samlhttp.Handler, methods *samlstore.Repository) Service {
	s.samlLogin = h
	s.samlMethods = methods
	return s
}

func init() {
	IdActions[samlstore.Subtype] = action.NewActionSet(
		action.NoOp,
		action.Read,
		action.Delete,
		action.ChangeState,
		action.Authenticate,
	)
}

const (
	samlApiUrlPrefixField = "attributes.api_url_prefix"
	samlIdpMetadataField  = "attributes.idp_metadata"
	samlGroupsField       = "attributes.groups_attribute"
)

// validateSamlAttributes checks the attributes of a new SAML auth method.
func validateSamlAttributes(attrs *pb.SamlAuthMethodAttributes, bad map[string]string) {
	u, err := url.Parse(attrs.GetApiUrlPrefix().GetValue())
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		bad[samlApiUrlPrefixField] = "This field is required and must be an https URL."
	}
	if _, err := metadata.Parse([]byte(attrs.GetIdpMetadata().GetValue())); err != nil {
		bad[samlIdpMetadataField] = "This field is required and must be the SAML metadata of one identity provider, with a signing certificate and an https redirect endpoint."
	}
	if g := attrs.GetGroupsAttribute(); g != nil && (strings.TrimSpace(g.GetValue()) == "" || len(g.GetValue()) > 512) {
		bad[samlGroupsField] = "This field must be an attribute name of at most 512 bytes."
	}
	if attrs.GetState() != "" || attrs.GetIdpEntityId() != "" || attrs.GetIdpSsoUrl() != "" ||
		len(attrs.GetIdpCertificates()) > 0 || attrs.GetEntityId() != "" || attrs.GetAcsUrl() != "" {
		bad[attributesField] = "Only api_url_prefix, idp_metadata and groups_attribute can be set."
	}
}

func validateSamlChangeStateRequest(req *pbs.ChangeStateRequest) error {
	bad := map[string]string{}
	if req.GetVersion() == 0 {
		bad[versionField] = "Resource version is required."
	}
	switch req.GetAttributes().GetFields()["state"].GetStringValue() {
	case samlstore.StateInactive, samlstore.StateActivePrivate, samlstore.StateActivePublic:
	default:
		bad[stateField] = fmt.Sprintf("Only supported values are %q, %q, or %q.", samlstore.StateInactive, samlstore.StateActivePrivate, samlstore.StateActivePublic)
	}
	if len(bad) > 0 {
		return handlers.InvalidArgumentErrorf("Invalid fields provided in request.", bad)
	}
	return nil
}

func samlAttributes(m *samlstore.AuthMethod) *pb.SamlAuthMethodAttributes {
	sp := samllogin.ServiceProvider(*m)
	certs := make([]string, 0, len(m.Certificates))
	for _, c := range m.Certificates {
		certs = append(certs, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})))
	}
	var groups *wrapperspb.StringValue
	if m.GroupsAttribute != "" {
		groups = wrapperspb.String(m.GroupsAttribute)
	}
	return &pb.SamlAuthMethodAttributes{
		GroupsAttribute: groups,
		State:           m.State,
		ApiUrlPrefix:    wrapperspb.String(m.APIURL),
		IdpEntityId:     m.Issuer,
		IdpSsoUrl:       m.SSOURL,
		IdpCertificates: certs,
		EntityId:        sp.EntityId,
		AcsUrl:          sp.ACS,
	}
}

func (s Service) samlRepo(ctx context.Context) (*samlstore.Repository, error) {
	if s.samlMethods == nil {
		return nil, errors.New(ctx, errors.Internal, "authmethods.(Service).samlRepo", "missing saml repository")
	}
	return s.samlMethods, nil
}

func (s Service) lookupSaml(ctx context.Context, id string) (*samlstore.AuthMethod, error) {
	const op = "authmethods.(Service).lookupSaml"
	repo, err := s.samlRepo(ctx)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	m, err := repo.LookupAuthMethod(ctx, id)
	switch {
	case stderrors.Is(err, samlstore.ErrNotFound):
		return nil, handlers.NotFoundErrorf("AuthMethod %q doesn't exist.", id)
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	}
	return &m, nil
}

func (s Service) createSamlInRepo(ctx context.Context, scopeId string, item *pb.AuthMethod) (*samlstore.AuthMethod, error) {
	const op = "authmethods.(Service).createSamlInRepo"
	repo, err := s.samlRepo(ctx)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	attrs := item.GetSamlAuthMethodsAttributes()
	idp, err := metadata.Parse([]byte(attrs.GetIdpMetadata().GetValue()))
	if err != nil {
		return nil, handlers.InvalidArgumentErrorf("Invalid fields provided in request.", map[string]string{samlIdpMetadataField: "Unusable identity provider metadata."})
	}
	id, err := repo.CreateAuthMethod(ctx, scopeId, item.GetName().GetValue(), item.GetDescription().GetValue(),
		strings.TrimRight(attrs.GetApiUrlPrefix().GetValue(), "/"), idp,
		samlstore.WithGroupsAttribute(attrs.GetGroupsAttribute().GetValue()))
	switch {
	case stderrors.Is(err, samlstore.ErrNotUnique):
		return nil, handlers.InvalidArgumentErrorf("Invalid fields provided in request.", map[string]string{globals.NameField: "This name is already in use."})
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	}
	return s.lookupSaml(ctx, id)
}

func (s Service) changeSamlState(ctx context.Context, scopeId string, req *pbs.ChangeStateRequest) (*samlstore.AuthMethod, error) {
	const op = "authmethods.(Service).changeSamlState"
	repo, err := s.samlRepo(ctx)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	err = repo.SetState(ctx, scopeId, req.GetId(), req.GetVersion(), req.GetAttributes().GetFields()["state"].GetStringValue())
	switch {
	case stderrors.Is(err, samlstore.ErrNotFound):
		return nil, handlers.NotFoundErrorf("AuthMethod %q doesn't exist at version %d.", req.GetId(), req.GetVersion())
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	}
	return s.lookupSaml(ctx, req.GetId())
}

// deleteSaml deletes the method and its accounts.
func (s Service) deleteSaml(ctx context.Context, scopeId, id string) (bool, error) {
	const op = "authmethods.(Service).deleteSaml"
	repo, err := s.samlRepo(ctx)
	if err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	err = repo.DeleteAuthMethod(ctx, scopeId, id)
	switch {
	case stderrors.Is(err, samlstore.ErrNotFound):
		return false, nil
	case err != nil:
		return false, errors.Wrap(ctx, err, op)
	}
	return true, nil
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
