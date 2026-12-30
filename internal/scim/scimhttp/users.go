// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimhttp

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"net/http"
	"strings"
	"time"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/auth/ldap"
	"github.com/paktek123/hadd/internal/auth/oidc"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/scim/scimfilter"
	"github.com/paktek123/hadd/internal/scim/scimpatch"
	"github.com/paktek123/hadd/internal/scim/scimresource"
	"github.com/paktek123/hadd/internal/scim/scimresponse"
	"github.com/paktek123/hadd/internal/scim/scimstore"
	"github.com/paktek123/hadd/internal/scim/scimuser"
)

const (
	// maxEmail is the longest email address an account can hold.
	maxEmail = 320
	// cleanupTimeout bounds removing what a failed create left behind.
	cleanupTimeout = 30 * time.Second
)

// errStale is returned for an update that changed nothing because another
// request changed the object first.
var errStale = stderrors.New("scimhttp: changed by another request")

// cleanupContext outlives the request: a client that disconnects must not
// leave a partly created object behind, which would refuse later creates.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// Accounts are the repositories that create the accounts of provisioned users.
type Accounts struct {
	LDAP *ldap.Repository
	OIDC *oidc.Repository
}

// Option changes what the handler serves.
type Option func(*handler)

// WithUsers serves /Users. Without it, or without both repositories, user
// requests are not found.
func WithUsers(a Accounts) Option {
	return func(h *handler) { h.accounts = a }
}

func (h *handler) registerUsers(mux *http.ServeMux) {
	if h.accounts.LDAP == nil || h.accounts.OIDC == nil {
		return
	}
	for pattern, f := range map[string]func(*request){
		"GET /scim/v2/{source}/Users":         (*request).listUsers,
		"POST /scim/v2/{source}/Users":        (*request).createUser,
		"GET /scim/v2/{source}/Users/{id}":    (*request).getUser,
		"PUT /scim/v2/{source}/Users/{id}":    (*request).replaceUser,
		"PATCH /scim/v2/{source}/Users/{id}":  (*request).patchUser,
		"DELETE /scim/v2/{source}/Users/{id}": (*request).deleteUser,
	} {
		mux.HandleFunc(pattern, h.authenticated(f))
	}
}

// auditUser records a change: ids and attribute names, never values.
func (q *request) auditUser(userId string, changed ...string) {
	const op = "scimhttp.(request).auditUser"
	q.writeAudit("user", userId, changed)
	if err := event.WriteObservation(q.r.Context(), op, event.WithDetails(
		"scim_source_id", q.source, "scim_token_id", q.tokenId, "scim_user_id", userId, "scim_changed", changed)); err != nil {
		event.WriteError(q.r.Context(), op, err)
	}
}

// failUser answers for an error of a user request.
func (q *request) failUser(err error) {
	if stderrors.Is(err, scimstore.ErrNotUnique) || errors.Match(errors.T(errors.NotUnique), err) {
		scimresponse.WriteError(q.w, http.StatusConflict, "uniqueness", "userName or externalId is already in use")
		return
	}
	q.fail(err)
}

func (q *request) userResource(ctx context.Context, link scimstore.UserLink) (scimresource.User, error) {
	user, _, err := q.iam.LookupUser(ctx, link.UserId)
	if err != nil {
		return scimresource.User{}, err
	}
	if user == nil {
		return scimresource.User{}, scimstore.ErrNotFound
	}
	email, fullName, err := q.account(ctx, link.AccountId)
	if err != nil {
		return scimresource.User{}, err
	}
	deactivated, err := q.store.Deactivated(ctx, link.UserId)
	if err != nil {
		return scimresource.User{}, err
	}
	return scimresource.NewUser(scimresource.Meta{
		Id:      link.UserId,
		BaseURL: q.apiURL + "/scim/v2/" + q.source,
		Created: user.GetCreateTime().GetTimestamp().AsTime(),
		Updated: user.GetUpdateTime().GetTimestamp().AsTime(),
	}, scimuser.User{
		UserName:    link.UserName,
		DisplayName: fullName,
		ExternalId:  link.ExternalId,
		Email:       email,
		Active:      !deactivated,
	})
}

// account returns the email address and full name of an account. The full name
// is the displayName of the SCIM user.
func (q *request) account(ctx context.Context, accountId string) (email, fullName string, err error) {
	if strings.HasPrefix(accountId, globals.LdapAccountPrefix+"_") {
		a, err := q.accounts.LDAP.LookupAccount(ctx, accountId)
		if err != nil || a == nil {
			return "", "", err
		}
		return a.GetEmail(), a.GetFullName(), nil
	}
	a, err := q.accounts.OIDC.LookupAccount(ctx, accountId)
	if err != nil || a == nil {
		return "", "", err
	}
	return a.GetEmail(), a.GetFullName(), nil
}

// setFullName stores the displayName of a user on its account.
func (q *request) setFullName(ctx context.Context, accountId, name string) error {
	var rows int
	var err error
	if strings.HasPrefix(accountId, globals.LdapAccountPrefix+"_") {
		rows, err = q.accounts.LDAP.SetAccountFullName(ctx, accountId, name)
	} else {
		var scopeId string
		if scopeId, _, err = q.store.SourceAuthMethod(ctx, q.source); err == nil {
			rows, err = q.accounts.OIDC.SetAccountFullName(ctx, scopeId, accountId, name)
		}
	}
	if err == nil && rows != 1 {
		return errStale
	}
	return err
}

func (q *request) writeUser(status int, userId string) {
	ctx := q.r.Context()
	link, err := q.store.LookupUser(ctx, q.source, userId)
	if err != nil {
		q.fail(err)
		return
	}
	res, err := q.userResource(ctx, link)
	if err != nil {
		q.fail(err)
		return
	}
	scimresource.Write(q.w, status, res, q.selection())
}

func (q *request) getUser() {
	q.writeUser(http.StatusOK, q.r.PathValue("id"))
}

func (q *request) listUsers() {
	ctx := q.r.Context()
	query := q.r.URL.Query()
	var filter *scimfilter.Filter
	if query.Has("filter") {
		f, err := scimfilter.Parse(query.Get("filter"), scimstore.UserFilterAttributes...)
		if err != nil {
			scimresponse.WriteError(q.w, http.StatusBadRequest, "invalidFilter", "unsupported filter")
			return
		}
		filter = &f
	}
	start, count, err := scimresponse.Paging(query.Get("startIndex"), query.Get("count"))
	if err != nil {
		scimresponse.WriteError(q.w, http.StatusBadRequest, "invalidValue", "invalid paging")
		return
	}
	links, total, err := q.store.ListUsers(ctx, q.source, filter, start, count)
	if err != nil {
		q.fail(err)
		return
	}
	var out []json.RawMessage
	selection := q.selection()
	for _, link := range links {
		res, err := q.userResource(ctx, link)
		if err != nil {
			q.fail(err)
			return
		}
		encoded, err := scimresource.Encode(selection, res)
		if err != nil {
			q.internal(err)
			return
		}
		out = append(out, encoded)
	}
	scimresponse.WriteList(q.w, out, total, start)
}

// createAccount creates the account of a new user. An existing account of the
// same login name or subject is never adopted: this fails.
func (q *request) createAccount(ctx context.Context, scopeId, authMethodId string, in scimuser.User, name string) (accountId string, remove func(context.Context) error, err error) {
	switch {
	case strings.HasPrefix(authMethodId, globals.LdapAuthMethodPrefix+"_"):
		a, err := ldap.NewAccount(ctx, scopeId, authMethodId, strings.ToLower(strings.TrimSpace(in.UserName)),
			ldap.WithFullName(ctx, name), ldap.WithEmail(ctx, in.Email))
		if err != nil {
			return "", nil, err
		}
		if a, err = q.accounts.LDAP.CreateAccount(ctx, a); err != nil {
			return "", nil, err
		}
		return a.PublicId, func(ctx context.Context) error {
			_, err := q.accounts.LDAP.DeleteAccount(ctx, a.PublicId)
			return err
		}, nil
	default:
		a, err := oidc.NewAccount(ctx, authMethodId, in.UserName, oidc.WithFullName(name), oidc.WithEmail(in.Email))
		if err != nil {
			return "", nil, err
		}
		if a, err = q.accounts.OIDC.CreateAccount(ctx, scopeId, a); err != nil {
			return "", nil, err
		}
		return a.PublicId, func(ctx context.Context) error {
			_, err := q.accounts.OIDC.DeleteAccount(ctx, scopeId, a.PublicId)
			return err
		}, nil
	}
}

func (q *request) createUser() {
	const op = "scimhttp.(request).createUser"
	ctx := q.r.Context()
	b, ok := q.body()
	if !ok {
		return
	}
	in, err := scimuser.Parse(b)
	if err != nil || len(in.Email) > maxEmail {
		scimresponse.WriteError(q.w, http.StatusBadRequest, bodyErrorType(b, "invalidValue"), "invalid user")
		return
	}
	// A userName or externalId already linked is refused before anything is
	// created. The database enforces both again.
	for attribute, value := range map[string]string{"userName": in.UserName, "externalId": in.ExternalId} {
		if value == "" {
			continue
		}
		_, total, err := q.store.ListUsers(ctx, q.source, &scimfilter.Filter{Attribute: attribute, Value: value}, 1, 0)
		if err != nil {
			q.fail(err)
			return
		}
		if total > 0 {
			q.failUser(scimstore.ErrNotUnique)
			return
		}
	}
	scopeId, authMethodId, err := q.store.SourceAuthMethod(ctx, q.source)
	if err != nil {
		q.fail(err)
		return
	}
	// The display name is kept on the account. User names are unique in a
	// scope and display names are not, so the hadd user takes the userName.
	fullName := in.DisplayName
	if strings.TrimSpace(fullName) == "" {
		fullName = in.UserName
	}
	accountId, removeAccount, err := q.createAccount(ctx, scopeId, authMethodId, in, fullName)
	if err != nil {
		q.failUser(err)
		return
	}
	var userId string
	// The user and account exist only if every step succeeds.
	undo := func() {
		ctx, cancel := cleanupContext(ctx)
		defer cancel()
		if userId != "" {
			if _, err := q.iam.DeleteUser(ctx, userId); err != nil {
				event.WriteError(ctx, op, err, event.WithInfoMsg("could not remove a partly created user", "user_id", userId))
			}
		}
		if err := removeAccount(ctx); err != nil {
			event.WriteError(ctx, op, err, event.WithInfoMsg("could not remove a partly created account", "account_id", accountId))
		}
	}
	user, err := iam.NewUser(ctx, scopeId, iam.WithName(in.UserName))
	if err == nil {
		user, err = q.iam.CreateUser(ctx, user)
	}
	if err == nil {
		userId = user.PublicId
		_, err = q.iam.AddUserAccounts(ctx, userId, user.Version, []string{accountId})
	}
	if err == nil {
		err = q.store.LinkUser(ctx, q.source, scimstore.UserLink{UserId: userId, AccountId: accountId, UserName: in.UserName, ExternalId: in.ExternalId})
	}
	if err == nil && !in.Active {
		err = q.store.Deactivate(ctx, q.source, userId)
	}
	if err != nil {
		undo()
		q.failUser(err)
		return
	}
	q.auditUser(userId, "userName", "displayName", "externalId", "active")
	q.writeUser(http.StatusCreated, userId)
}

// deactivate stops the user. It is repeated even for an inactive user: it
// succeeds and changes nothing. It answers the request itself if it fails.
func (q *request) deactivate(userId string) bool {
	ctx := q.r.Context()
	deactivated, err := q.store.Deactivated(ctx, userId)
	if err == nil {
		err = q.store.Deactivate(ctx, q.source, userId)
	}
	if err != nil {
		q.fail(err)
		return false
	}
	if !deactivated {
		q.auditUser(userId, "active")
	}
	return true
}

// refuse answers for a request that cannot be applied. If it asks to
// deactivate the user, that is still done first.
func (q *request) refuse(userId string, deactivates bool, scimType, detail string) {
	if deactivates && !q.deactivate(userId) {
		return
	}
	scimresponse.WriteError(q.w, http.StatusBadRequest, scimType, detail)
}

// apply changes a user the source manages.
//
// Deactivation comes first and is kept even if the rest of the request is
// refused, so that no other attribute can hold up removing access. Activation
// comes last, after everything else succeeded. The other attributes are stored
// separately, so only one of them can change in a request.
func (q *request) apply(link scimstore.UserLink, c scimpatch.UserChanges) {
	ctx := q.r.Context()
	id := link.UserId
	deactivated, err := q.store.Deactivated(ctx, id)
	if err != nil {
		q.fail(err)
		return
	}
	if c.Active != nil && !*c.Active && !q.deactivate(id) {
		return
	}
	// The account keeps the login name or subject it was created with.
	if c.UserName != nil && !strings.EqualFold(*c.UserName, link.UserName) {
		scimresponse.WriteError(q.w, http.StatusBadRequest, "mutability", "userName cannot be changed")
		return
	}
	_, fullName, err := q.account(ctx, link.AccountId)
	if err != nil {
		q.fail(err)
		return
	}
	rename := c.DisplayName != nil && strings.TrimSpace(*c.DisplayName) != "" && *c.DisplayName != fullName
	relink := c.ExternalId != nil && *c.ExternalId != "" && *c.ExternalId != link.ExternalId
	switch {
	case rename && relink:
		scimresponse.WriteError(q.w, http.StatusBadRequest, "mutability", "change displayName and externalId in separate requests")
		return
	case rename:
		if err := q.setFullName(ctx, link.AccountId, *c.DisplayName); err != nil {
			q.failUser(err)
			return
		}
		q.auditUser(id, "displayName")
	case relink:
		if err := q.store.UpdateUserLink(ctx, q.source, id, link.UserName, *c.ExternalId); err != nil {
			q.failUser(err)
			return
		}
		q.auditUser(id, "externalId")
	}
	if c.Active != nil && *c.Active && deactivated {
		if err := q.store.Reactivate(ctx, q.source, id); err != nil {
			q.fail(err)
			return
		}
		q.auditUser(id, "active")
	}
	q.writeUser(http.StatusOK, id)
}

// managedUser reads the link and the body of a change. Whether the user is this
// source's comes first, so that another source's user answers 404 whatever the
// body is.
func (q *request) managedUser() (scimstore.UserLink, []byte, bool) {
	link, err := q.store.LookupUser(q.r.Context(), q.source, q.r.PathValue("id"))
	if err != nil {
		q.fail(err)
		return scimstore.UserLink{}, nil, false
	}
	b, ok := q.body()
	return link, b, ok
}

// replaceUser is PUT. An omitted displayName, externalId or active is kept, so
// that leaving out active never reactivates a user.
func (q *request) replaceUser() {
	link, b, ok := q.managedUser()
	if !ok {
		return
	}
	in, err := scimuser.Parse(b)
	var sent struct {
		Active *bool `json:"active"`
	}
	if err != nil || json.Unmarshal(b, &sent) != nil {
		q.refuse(link.UserId, scimpatch.ResourceDeactivates(b), bodyErrorType(b, "invalidValue"), "invalid user")
		return
	}
	q.apply(link, scimpatch.UserChanges{Active: sent.Active, UserName: &in.UserName, DisplayName: &in.DisplayName, ExternalId: &in.ExternalId})
}

func (q *request) patchUser() {
	link, b, ok := q.managedUser()
	if !ok {
		return
	}
	changes, err := scimpatch.ParseUser(b)
	if err != nil {
		scimType := bodyErrorType(b, "invalidPath")
		if stderrors.Is(err, scimpatch.ErrNoTarget) {
			scimType = "noTarget"
		}
		q.refuse(link.UserId, scimpatch.Deactivates(b), scimType, "unsupported patch")
		return
	}
	q.apply(link, changes)
}

// deleteUser deactivates the user and stops managing it. The hadd user is kept.
func (q *request) deleteUser() {
	id := q.r.PathValue("id")
	if err := q.store.DeleteUser(q.r.Context(), q.source, id); err != nil {
		q.fail(err)
		return
	}
	q.auditUser(id, "active", "deleted")
	q.w.WriteHeader(http.StatusNoContent)
}
