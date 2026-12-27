// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimstore

import (
	"context"
	"database/sql"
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
select public_id, scope_id, auth_method_id, name, create_time from scim_source
 where scope_id = ? order by create_time, public_id`, []any{scopeId})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var out []Source
	for rows.Next() {
		var s Source
		if err := rows.Scan(&s.PublicId, &s.ScopeId, &s.AuthMethodId, &s.Name, &s.CreateTime); err != nil {
			return nil, errors.Wrap(ctx, err, op)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return out, nil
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
