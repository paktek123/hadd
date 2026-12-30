// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimstore

import (
	"context"
	"database/sql"
	stderrors "errors"
	"time"

	"github.com/paktek123/hadd/internal/errors"
)

// Source is a provisioning source.
type Source struct {
	PublicId     string
	ScopeId      string
	AuthMethodId string
	Name         string
	CreateTime   time.Time
	// RequireProvisionedUsers refuses sign-in to users the source did not
	// provision.
	RequireProvisionedUsers bool
}

// Token describes a bearer token. It never holds the token or its digest.
type Token struct {
	PublicId       string
	CreateTime     time.Time
	ExpirationTime time.Time
	RevokedTime    time.Time // zero unless revoked
}

// ListSources returns the sources of a scope.
func (r *Repository) ListSources(ctx context.Context, scopeId string) ([]Source, error) {
	const op = "scimstore.(Repository).ListSources"
	if scopeId == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing scope id")
	}
	rows, err := r.reader.Query(ctx, `
select public_id, scope_id, auth_method_id, name, create_time, require_provisioned_users from scim_source
 where scope_id = ? order by create_time, public_id`, []any{scopeId})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var out []Source
	for rows.Next() {
		var s Source
		if err := rows.Scan(&s.PublicId, &s.ScopeId, &s.AuthMethodId, &s.Name, &s.CreateTime, &s.RequireProvisionedUsers); err != nil {
			return nil, errors.Wrap(ctx, err, op)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return out, nil
}

// RequiresProvisionedUsers reports whether the auth method has a source that
// refuses sign-in to users it did not provision.
func (r *Repository) RequiresProvisionedUsers(ctx context.Context, scopeId, authMethodId string) (bool, error) {
	const op = "scimstore.(Repository).RequiresProvisionedUsers"
	sources, err := r.ListSources(ctx, scopeId)
	if err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	for _, s := range sources {
		if s.AuthMethodId == authMethodId && s.RequireProvisionedUsers {
			return true, nil
		}
	}
	return false, nil
}

// SetRequireProvisionedUsers sets whether a source refuses sign-in to users it
// did not provision. Auth tokens that already exist are not changed.
func (r *Repository) SetRequireProvisionedUsers(ctx context.Context, sourceId string, require bool) error {
	const op = "scimstore.(Repository).SetRequireProvisionedUsers"
	if sourceId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "missing source id")
	}
	n, err := r.exec(ctx, op, `update scim_source set require_provisioned_users = ? where public_id = ?`, require, sourceId)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// ListTokens returns the tokens of a source, including revoked and expired
// ones.
func (r *Repository) ListTokens(ctx context.Context, sourceId string) ([]Token, error) {
	const op = "scimstore.(Repository).ListTokens"
	if sourceId == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing source id")
	}
	rows, err := r.reader.Query(ctx, `
select public_id, create_time, expiration_time, revoked_time from scim_token
 where source_id = ? order by create_time, public_id`, []any{sourceId})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		var revoked sql.NullTime
		if err := rows.Scan(&t.PublicId, &t.CreateTime, &t.ExpirationTime, &revoked); err != nil {
			return nil, errors.Wrap(ctx, err, op)
		}
		t.RevokedTime = revoked.Time
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return out, nil
}

// DeleteSource deletes a source of the scope with its tokens and links. The
// users and groups it managed remain.
func (r *Repository) DeleteSource(ctx context.Context, scopeId, sourceId string) error {
	const op = "scimstore.(Repository).DeleteSource"
	if scopeId == "" || sourceId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "scope and source are required")
	}
	n, err := r.exec(ctx, op, `delete from scim_source where public_id = ? and scope_id = ?`, sourceId, scopeId)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// SourceFor returns the source of an auth method, or ErrNotFound.
func (r *Repository) SourceFor(ctx context.Context, scopeId, authMethodId string) (string, error) {
	const op = "scimstore.(Repository).SourceFor"
	sources, err := r.ListSources(ctx, scopeId)
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	for _, s := range sources {
		if s.AuthMethodId == authMethodId {
			return s.PublicId, nil
		}
	}
	return "", ErrNotFound
}

// EnsureSource returns the source of an auth method and creates it if there is
// none. It is named after the auth method, so that an auth method gets only one
// even when two requests run at once.
func (r *Repository) EnsureSource(ctx context.Context, scopeId, authMethodId string) (string, error) {
	const op = "scimstore.(Repository).EnsureSource"
	id, err := r.SourceFor(ctx, scopeId, authMethodId)
	if !stderrors.Is(err, ErrNotFound) {
		return id, err
	}
	id, err = r.CreateSource(ctx, scopeId, authMethodId, authMethodId)
	if stderrors.Is(err, ErrNotUnique) {
		return r.SourceFor(ctx, scopeId, authMethodId)
	}
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	return id, nil
}

// ActiveTokenDigests returns the digests of the unrevoked, unexpired tokens of
// every source. It is for telling requests that carry a real token from the
// rest before they are authenticated; it does not authenticate anything.
func (r *Repository) ActiveTokenDigests(ctx context.Context) ([][]byte, error) {
	const op = "scimstore.(Repository).ActiveTokenDigests"
	rows, err := r.reader.Query(ctx, `
select token_hash from scim_token
 where revoked_time is null and expiration_time > ?`, []any{r.clock()})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var hash []byte
		if err := rows.Scan(&hash); err != nil {
			return nil, errors.Wrap(ctx, err, op)
		}
		out = append(out, hash)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return out, nil
}
