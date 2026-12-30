// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package samllogin runs the two steps of an SP initiated SAML login: it makes
// the request sent to the identity provider and accepts its answer. It issues
// no token; samlhttp does that once the user has confirmed.
package samllogin

import (
	"context"
	stderrors "errors"
	"time"

	"github.com/paktek123/hadd/internal/auth/saml/attributes"
	"github.com/paktek123/hadd/internal/auth/saml/authnrequest"
	"github.com/paktek123/hadd/internal/auth/saml/conditions"
	"github.com/paktek123/hadd/internal/auth/saml/response"
	"github.com/paktek123/hadd/internal/auth/saml/samlflow"
	"github.com/paktek123/hadd/internal/auth/saml/samlstore"
	"github.com/paktek123/hadd/internal/auth/saml/verify"
	"github.com/paktek123/hadd/internal/errors"
)

// ErrRefused is the one answer for a response that must not log anyone in. The
// cause goes to the caller's log, never to the user.
var ErrRefused = stderrors.New("saml: login refused")

// URLs are the addresses of an auth method's service provider. They come from
// the configured public address, never from a request.
type URLs struct {
	EntityId string
	ACS      string
}

// ServiceProvider returns the URLs of the auth method.
func ServiceProvider(m samlstore.AuthMethod) URLs {
	base := m.APIURL + "/v1/auth-methods/" + m.PublicId
	return URLs{EntityId: base, ACS: base + ":authenticate:callback"}
}

// Service runs logins.
type Service struct {
	methods *samlstore.Repository
	state   *samlflow.Store
	clock   func() time.Time
}

// New returns a Service. Both arguments are required.
func New(ctx context.Context, methods *samlstore.Repository, state *samlflow.Store) (*Service, error) {
	if methods == nil || state == nil {
		return nil, errors.New(ctx, errors.InvalidParameter, "samllogin.New", "missing repository")
	}
	return &Service{methods: methods, state: state, clock: time.Now}, nil
}

// Start records an authentication request and returns the URL that takes the
// browser to the identity provider. browserSecret is a random value of at
// least 32 bytes that the browser must present again with the answer.
func (s *Service) Start(ctx context.Context, authMethodId, browserSecret, relayState string) (string, error) {
	const op = "samllogin.(Service).Start"
	m, err := s.methods.LookupAuthMethod(ctx, authMethodId)
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	if !m.Active {
		return "", refused("inactive auth method")
	}
	sp := ServiceProvider(m)
	redirect, id, err := authnrequest.RedirectURL(authnrequest.Params{Issuer: sp.EntityId, ACSURL: sp.ACS, Destination: m.SSOURL}, relayState, s.clock())
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	if err := s.state.StartRequest(ctx, m.PublicId, id, browserSecret); err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	return redirect, nil
}

// Finish accepts the identity provider's answer and returns the id of the
// account it proves, creating the account on the first login, which created
// reports. Every check must
// pass: the signature, the conditions, an outstanding request started by the
// same browser, and that the assertion was not used before.
//
// An error matching ErrRefused means the response was not acceptable; any other
// error means it could not be checked. Neither logs anyone in.
func (s *Service) Finish(ctx context.Context, authMethodId, browserSecret string, doc []byte) (accountId string, created bool, retErr error) {
	const op = "samllogin.(Service).Finish"
	m, err := s.methods.LookupAuthMethod(ctx, authMethodId)
	switch {
	case stderrors.Is(err, samlstore.ErrNotFound):
		return "", false, refused("unknown auth method")
	case err != nil:
		return "", false, errors.Wrap(ctx, err, op)
	}
	if !m.Active {
		return "", false, refused("inactive auth method")
	}
	sp := ServiceProvider(m)
	// Not yet trusted: it only has to agree with the signed value below.
	inResponseTo, err := response.Check(doc, sp.ACS)
	if err != nil {
		return "", false, refused("response structure")
	}
	a, err := verify.Assertion(doc, sp.ACS, m.Certificates)
	if err != nil {
		return "", false, refused("signature")
	}
	want := conditions.Expected{Issuer: m.Issuer, Audience: sp.EntityId, Recipient: sp.ACS, InResponseTo: inResponseTo}
	if err := conditions.Check(a.Conditions, want, s.clock()); err != nil {
		// The error names the failed condition, not what the assertion said.
		return "", false, refused(err.Error())
	}
	subject, err := attributes.Subject(a.NameIDFormat, a.NameID)
	if err != nil {
		return "", false, refused("subject")
	}
	// The request is used up only by a signed answer, so that nobody else can
	// cancel a login.
	switch err := s.state.ConsumeRequest(ctx, m.PublicId, inResponseTo, browserSecret); {
	case stderrors.Is(err, samlflow.ErrRefused):
		return "", false, refused("no such request")
	case err != nil:
		return "", false, errors.Wrap(ctx, err, op)
	}
	switch err := s.state.UseAssertion(ctx, m.PublicId, a.ID, a.Conditions.NotOnOrAfter); {
	case stderrors.Is(err, samlflow.ErrRefused):
		return "", false, refused("assertion used before")
	case err != nil:
		return "", false, errors.Wrap(ctx, err, op)
	}
	var groups []string
	if m.GroupsAttribute != "" {
		mapped, err := attributes.Map(attributes.Mapping{Groups: m.GroupsAttribute}, subject, a.Attributes)
		if err != nil {
			return "", false, refused("groups attribute")
		}
		if _, ok := a.Attributes[m.GroupsAttribute]; ok {
			groups = append([]string{}, mapped.Groups...)
		}
	}
	// Email and name are not mapped, so they stay empty.
	accountId, created, err = s.methods.UpsertAccount(ctx, m.PublicId, m.Issuer, subject, "", "")
	if err != nil {
		return "", false, errors.Wrap(ctx, err, op)
	}
	// A sign-in whose memberships cannot be brought up to date is refused, so
	// that nobody keeps a membership the assertion no longer supports.
	if m.GroupsAttribute != "" {
		if err := s.methods.SetMemberships(ctx, m.PublicId, accountId, groups); err != nil {
			return "", false, errors.Wrap(ctx, err, op)
		}
	}
	return accountId, created, nil
}

type refusal struct{ reason string }

func (r refusal) Error() string        { return ErrRefused.Error() + ": " + r.reason }
func (r refusal) Is(target error) bool { return target == ErrRefused }

func refused(reason string) error { return refusal{reason: reason} }

// Refused returns an error matching ErrRefused that names why, for the log.
// reason must be a fixed text: never a value taken from the request.
func Refused(reason string) error { return refused(reason) }
