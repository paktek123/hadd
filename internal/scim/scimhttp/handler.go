// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimhttp serves the SCIM Users, Groups and discovery requests of
// provisioning sources. The controller serves it on the API listener when
// scim_public_url is set.
//
// Every request is authenticated with a token of the source in its path. A
// request can read and change only what that source manages.
package scimhttp

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/scim/scimconfig"
	"github.com/paktek123/hadd/internal/scim/scimfilter"
	"github.com/paktek123/hadd/internal/scim/scimgroup"
	"github.com/paktek123/hadd/internal/scim/scimgrouppatch"
	"github.com/paktek123/hadd/internal/scim/scimresource"
	"github.com/paktek123/hadd/internal/scim/scimresponse"
	"github.com/paktek123/hadd/internal/scim/scimschema"
	"github.com/paktek123/hadd/internal/scim/scimstore"
	"github.com/paktek123/hadd/internal/scim/scimsync"
	"github.com/paktek123/hadd/internal/scim/scimtoken"
)

const maxBody = 1 << 20

type handler struct {
	store    *scimstore.Repository
	iam      *iam.Repository
	apiURL   string
	accounts Accounts
}

// request is one authenticated request.
type request struct {
	*handler
	w               http.ResponseWriter
	r               *http.Request
	source, tokenId string
}

// New returns the handler of /scim/v2/{source id}/. apiURL is the configured
// public https address of the API, without a trailing slash; resource
// locations are never built from the request.
func New(ctx context.Context, store *scimstore.Repository, groups *iam.Repository, apiURL string, opts ...Option) (http.Handler, error) {
	const op = "scimhttp.New"
	if store == nil || groups == nil || !strings.HasPrefix(apiURL, "https://") || strings.HasSuffix(apiURL, "/") {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "repositories and an https api URL are required")
	}
	h := &handler{store: store, iam: groups, apiURL: apiURL}
	for _, o := range opts {
		o(h)
	}
	mux := http.NewServeMux()
	h.registerUsers(mux)
	for pattern, f := range map[string]func(*request){
		"GET /scim/v2/{source}/ServiceProviderConfig": func(q *request) { scimconfig.ServeHTTP(q.w, q.r) },
		"GET /scim/v2/{source}/ResourceTypes":         func(q *request) { scimschema.ResourceTypes(q.w, q.r) },
		"GET /scim/v2/{source}/Schemas":               func(q *request) { scimschema.Schemas(q.w, q.r) },
		"GET /scim/v2/{source}/ResourceTypes/{id}": func(q *request) {
			scimschema.ResourceType(q.w, q.r, q.r.PathValue("id"))
		},
		"GET /scim/v2/{source}/Schemas/{id}": func(q *request) {
			scimschema.Schema(q.w, q.r, q.r.PathValue("id"))
		},
		"GET /scim/v2/{source}/Groups":         (*request).listGroups,
		"POST /scim/v2/{source}/Groups":        (*request).createGroup,
		"GET /scim/v2/{source}/Groups/{id}":    (*request).getGroup,
		"PUT /scim/v2/{source}/Groups/{id}":    (*request).replaceGroup,
		"PATCH /scim/v2/{source}/Groups/{id}":  (*request).patchGroup,
		"DELETE /scim/v2/{source}/Groups/{id}": (*request).deleteGroup,
	} {
		mux.HandleFunc(pattern, h.authenticated(f))
	}
	// Anything else under a source answers 404, but only to its token.
	mux.HandleFunc("/scim/v2/{source}/", h.authenticated(func(q *request) {
		scimresponse.WriteError(q.w, http.StatusNotFound, "", "not found")
	}))
	return mux, nil
}

func (h *handler) authenticated(f func(*request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		source := r.PathValue("source")
		tokenId, err := h.store.Authenticate(r.Context(), source, r.Header.Get("Authorization"))
		switch {
		case stderrors.Is(err, scimtoken.ErrUnauthorized):
			// The same answer for a bad token and an unknown source.
			w.Header().Set("WWW-Authenticate", "Bearer")
			scimresponse.WriteError(w, http.StatusUnauthorized, "", "unauthorized")
			return
		case err != nil:
			q := &request{handler: h, w: w, r: r}
			q.internal(err)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		f(&request{handler: h, w: w, r: r, source: source, tokenId: tokenId})
	}
}

// selection reads which attributes the client wants back.
func (q *request) selection() scimresource.Selection {
	return scimresource.NewSelection(q.r.URL.Query())
}

// bodyErrorType names why a body is refused: invalidSyntax if it is not JSON
// at all (RFC 7644 3.12), else otherwise.
func bodyErrorType(body []byte, otherwise string) string {
	if !json.Valid(body) {
		return "invalidSyntax"
	}
	return otherwise
}

// internal answers 500 and keeps the cause in the log.
func (q *request) internal(err error) {
	const op = "scimhttp.(request).internal"
	event.WriteError(q.r.Context(), op, err)
	scimresponse.WriteError(q.w, http.StatusInternalServerError, "", "internal error")
}

// fail answers for an error of a repository.
func (q *request) fail(err error) {
	switch {
	case stderrors.Is(err, scimstore.ErrNotFound):
		scimresponse.WriteError(q.w, http.StatusNotFound, "", "not found")
	case stderrors.Is(err, errStale):
		scimresponse.WriteError(q.w, http.StatusConflict, "", "changed by another request, try again")
	case stderrors.Is(err, scimsync.ErrNotManaged):
		scimresponse.WriteError(q.w, http.StatusBadRequest, "invalidValue", "a member is not managed by this source")
	case stderrors.Is(err, scimstore.ErrNotUnique), errors.Match(errors.T(errors.NotUnique), err):
		scimresponse.WriteError(q.w, http.StatusConflict, "uniqueness", "displayName or externalId is already in use")
	default:
		q.internal(err)
	}
}

// audit records a change: ids and attribute names, never values.
func (q *request) audit(groupId string, changed ...string) {
	const op = "scimhttp.(request).audit"
	q.writeAudit("group", groupId, changed)
	if err := event.WriteObservation(q.r.Context(), op, event.WithDetails(
		"scim_source_id", q.source, "scim_token_id", q.tokenId, "scim_group_id", groupId, "scim_changed", changed)); err != nil {
		event.WriteError(q.r.Context(), op, err)
	}
}

func (q *request) body() ([]byte, bool) {
	b, err := io.ReadAll(q.r.Body)
	if err != nil {
		scimresponse.WriteError(q.w, http.StatusRequestEntityTooLarge, "", "request body could not be read")
		return nil, false
	}
	return b, true
}

// members returns every member of the group. LookupGroup stops at the list
// limit, which would hide members from the checks below.
func (q *request) members(ctx context.Context, groupId string) ([]*iam.GroupMember, error) {
	return q.iam.ListGroupMembers(ctx, groupId, iam.WithLimit(-1))
}

// resource builds the resource of a managed group. Only members the source
// manages are shown: the others are none of its business.
func (q *request) resource(ctx context.Context, link scimstore.GroupLink) (scimresource.Group, error) {
	group, _, err := q.iam.LookupGroup(ctx, link.GroupId)
	if err != nil {
		return scimresource.Group{}, err
	}
	if group == nil {
		return scimresource.Group{}, scimstore.ErrNotFound
	}
	members, err := q.members(ctx, link.GroupId)
	if err != nil {
		return scimresource.Group{}, err
	}
	g := scimgroup.Group{DisplayName: group.Name, ExternalId: link.ExternalId}
	for _, m := range members {
		switch _, err := q.store.LookupUser(ctx, q.source, m.MemberId); {
		case err == nil:
			g.MemberIds = append(g.MemberIds, m.MemberId)
		case !stderrors.Is(err, scimstore.ErrNotFound):
			return scimresource.Group{}, err
		}
	}
	return scimresource.NewGroup(scimresource.Meta{
		Id:      link.GroupId,
		BaseURL: q.apiURL + "/scim/v2/" + q.source,
		Created: group.GetCreateTime().GetTimestamp().AsTime(),
		Updated: group.GetUpdateTime().GetTimestamp().AsTime(),
	}, g)
}

func (q *request) writeGroup(status int, groupId string) {
	ctx := q.r.Context()
	link, err := q.store.LookupGroup(ctx, q.source, groupId)
	if err != nil {
		q.fail(err)
		return
	}
	res, err := q.resource(ctx, link)
	if err != nil {
		q.fail(err)
		return
	}
	scimresource.Write(q.w, status, res, q.selection())
}

func (q *request) getGroup() {
	q.writeGroup(http.StatusOK, q.r.PathValue("id"))
}

func (q *request) listGroups() {
	ctx := q.r.Context()
	query := q.r.URL.Query()
	var filter *scimfilter.Filter
	if query.Has("filter") {
		f, err := scimfilter.Parse(query.Get("filter"), scimstore.GroupFilterAttributes...)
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
	links, total, err := q.store.ListGroups(ctx, q.source, filter, start, count)
	if err != nil {
		q.fail(err)
		return
	}
	var out []json.RawMessage
	selection := q.selection()
	for _, link := range links {
		res, err := q.resource(ctx, link)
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

func (q *request) createGroup() {
	ctx := q.r.Context()
	b, ok := q.body()
	if !ok {
		return
	}
	in, err := scimgroup.Parse(b)
	if err != nil {
		scimresponse.WriteError(q.w, http.StatusBadRequest, bodyErrorType(b, "invalidValue"), "invalid group")
		return
	}
	// Refuse unmanaged members before anything is created.
	for _, id := range in.MemberIds {
		switch _, err := q.store.LookupUser(ctx, q.source, id); {
		case stderrors.Is(err, scimstore.ErrNotFound):
			q.fail(scimsync.ErrNotManaged)
			return
		case err != nil:
			q.fail(err)
			return
		}
	}
	scope, err := q.store.SourceScope(ctx, q.source)
	if err != nil {
		q.fail(err)
		return
	}
	group, err := iam.NewGroup(ctx, scope, iam.WithName(in.DisplayName))
	if err != nil {
		q.fail(err)
		return
	}
	// An existing group of this name is never adopted: this fails.
	if group, err = q.iam.CreateGroup(ctx, group); err != nil {
		q.fail(err)
		return
	}
	err = q.store.LinkGroup(ctx, q.source, group.PublicId, in.ExternalId)
	if err == nil && len(in.MemberIds) > 0 {
		err = scimsync.ChangeMembers(ctx, q.store, q.iam, q.source, group.PublicId,
			[]scimgrouppatch.Change{{Kind: scimgrouppatch.AddMembers, MemberIds: in.MemberIds}})
	}
	if err != nil {
		cleanup, cancel := cleanupContext(ctx)
		defer cancel()
		if _, derr := q.iam.DeleteGroup(cleanup, group.PublicId); derr != nil {
			event.WriteError(ctx, "scimhttp.(request).createGroup", derr, event.WithInfoMsg("could not remove a partly created group", "group_id", group.PublicId))
		}
		q.fail(err)
		return
	}
	q.audit(group.PublicId, "displayName", "externalId", "members")
	q.writeGroup(http.StatusCreated, group.PublicId)
}

func (q *request) patchGroup() {
	ctx := q.r.Context()
	id := q.r.PathValue("id")
	// Whether the group is this source's comes first, so that another
	// source's group answers 404 whatever the body is.
	if err := q.store.ManagesGroup(ctx, q.source, id); err != nil {
		q.fail(err)
		return
	}
	b, ok := q.body()
	if !ok {
		return
	}
	changes, err := scimgrouppatch.Parse(b)
	if err != nil {
		scimType := bodyErrorType(b, "invalidPath")
		if stderrors.Is(err, scimgrouppatch.ErrNoTarget) {
			scimType = "noTarget"
		}
		scimresponse.WriteError(q.w, http.StatusBadRequest, scimType, "unsupported patch")
		return
	}
	// externalId is stored apart from the rest, so it changes alone.
	if slices.ContainsFunc(changes, func(c scimgrouppatch.Change) bool { return c.Kind == scimgrouppatch.SetExternalId }) {
		if len(changes) != 1 {
			scimresponse.WriteError(q.w, http.StatusBadRequest, "mutability", "change externalId in a request of its own")
			return
		}
		if err := q.store.UpdateGroupLink(ctx, q.source, id, changes[0].ExternalId); err != nil {
			q.fail(err)
			return
		}
		q.audit(id, "externalId")
		q.writeGroup(http.StatusOK, id)
		return
	}
	renames := 0
	for _, c := range changes {
		if c.Kind == scimgrouppatch.Rename {
			renames++
		}
	}
	if renames == 1 && len(changes) == 1 {
		if err := q.rename(ctx, id, changes[0].Name); err != nil {
			q.fail(err)
			return
		}
		q.audit(id, "displayName")
	} else {
		if err := scimsync.ChangeMembers(ctx, q.store, q.iam, q.source, id, changes); err != nil {
			q.fail(err)
			return
		}
		changed := []string{"members"}
		if renames > 0 {
			changed = append(changed, "displayName")
		}
		q.audit(id, changed...)
	}
	q.writeGroup(http.StatusOK, id)
}

func (q *request) rename(ctx context.Context, groupId, name string) error {
	group, _, err := q.iam.LookupGroup(ctx, groupId)
	if err != nil {
		return err
	}
	if group == nil {
		return scimstore.ErrNotFound
	}
	group.Name = name
	_, _, rows, err := q.iam.UpdateGroup(ctx, group, group.Version, []string{"name"})
	if err == nil && rows != 1 {
		return errStale
	}
	return err
}

// replaceGroup replaces the displayName, externalId or members of a group.
// displayName and members are stored in one transaction. externalId is stored
// separately, so a request that changes it and anything else is refused: a
// replace is applied completely or not at all. An omitted externalId is kept. Members the source does not manage are never removed.
func (q *request) replaceGroup() {
	ctx := q.r.Context()
	id := q.r.PathValue("id")
	link, err := q.store.LookupGroup(ctx, q.source, id)
	if err != nil {
		q.fail(err)
		return
	}
	b, ok := q.body()
	if !ok {
		return
	}
	in, err := scimgroup.Parse(b)
	if err != nil {
		scimresponse.WriteError(q.w, http.StatusBadRequest, bodyErrorType(b, "invalidValue"), "invalid group")
		return
	}
	members, err := q.members(ctx, id)
	if err != nil {
		q.fail(err)
		return
	}
	// The members the request would add to, or remove from, the group.
	current := map[string]bool{}
	managed := map[string]bool{}
	for _, m := range members {
		current[m.MemberId] = true
		switch _, err := q.store.LookupUser(ctx, q.source, m.MemberId); {
		case err == nil:
			managed[m.MemberId] = true
		case !stderrors.Is(err, scimstore.ErrNotFound):
			q.fail(err)
			return
		}
	}
	membersChanged := false
	for _, userId := range in.MemberIds {
		if !current[userId] {
			membersChanged = true
		}
		delete(managed, userId)
	}
	membersChanged = membersChanged || len(managed) > 0

	var changed []string
	if in.DisplayName != link.DisplayName {
		changed = append(changed, "displayName")
	}
	if in.ExternalId != "" && in.ExternalId != link.ExternalId {
		changed = append(changed, "externalId")
	}
	if membersChanged {
		changed = append(changed, "members")
	}
	switch {
	case len(changed) == 0:
		q.writeGroup(http.StatusOK, id)
		return
	case len(changed) > 1 && slices.Contains(changed, "externalId"):
		scimresponse.WriteError(q.w, http.StatusBadRequest, "mutability", "change externalId in a request of its own")
		return
	}
	switch {
	case membersChanged:
		changes := []scimgrouppatch.Change{{Kind: scimgrouppatch.ReplaceMembers, MemberIds: in.MemberIds}}
		if in.DisplayName != link.DisplayName {
			changes = append(changes, scimgrouppatch.Change{Kind: scimgrouppatch.Rename, Name: in.DisplayName})
		}
		err = scimsync.ChangeMembers(ctx, q.store, q.iam, q.source, id, changes)
	case changed[0] == "displayName":
		err = q.rename(ctx, id, in.DisplayName)
	default:
		err = q.store.UpdateGroupLink(ctx, q.source, id, in.ExternalId)
	}
	if err != nil {
		q.fail(err)
		return
	}
	q.audit(id, changed...)
	q.writeGroup(http.StatusOK, id)
}

// deleteGroup removes a group only if no role has it as a principal and the
// source manages every member.
func (q *request) deleteGroup() {
	ctx := q.r.Context()
	id := q.r.PathValue("id")
	if err := q.store.ManagesGroup(ctx, q.source, id); err != nil {
		q.fail(err)
		return
	}
	hasRoles, err := q.store.GroupHasRoles(ctx, id)
	if err != nil {
		q.fail(err)
		return
	}
	members, err := q.members(ctx, id)
	if err != nil {
		q.fail(err)
		return
	}
	for _, m := range members {
		switch _, err := q.store.LookupUser(ctx, q.source, m.MemberId); {
		case stderrors.Is(err, scimstore.ErrNotFound):
			scimresponse.WriteError(q.w, http.StatusConflict, "mutability", "the group has members this source does not manage")
			return
		case err != nil:
			q.fail(err)
			return
		}
	}
	if hasRoles {
		scimresponse.WriteError(q.w, http.StatusConflict, "mutability", "the group is assigned to a role; an administrator must remove it first")
		return
	}
	if _, err := q.iam.DeleteGroup(ctx, id); err != nil {
		q.fail(err)
		return
	}
	q.audit(id, "deleted")
	q.w.WriteHeader(http.StatusNoContent)
}
