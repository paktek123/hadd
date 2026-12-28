// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimstore

import (
	"context"

	"github.com/paktek123/hadd/internal/errors"
)

// SourceScope returns the scope of a source.
func (r *Repository) SourceScope(ctx context.Context, sourceId string) (string, error) {
	const op = "scimstore.(Repository).SourceScope"
	rows, err := r.reader.Query(ctx, `select scope_id from scim_source where public_id = ?`, []any{sourceId})
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var scope string
	if rows.Next() {
		if err := rows.Scan(&scope); err != nil {
			return "", errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	if scope == "" {
		return "", ErrNotFound
	}
	return scope, nil
}

// LookupGroup returns a group the source manages.
func (r *Repository) LookupGroup(ctx context.Context, sourceId, groupId string) (GroupLink, error) {
	const op = "scimstore.(Repository).LookupGroup"
	rows, err := r.reader.Query(ctx, `
select l.group_id, coalesce(g.name, ''), coalesce(l.external_id, '')
  from scim_group_link l join iam_group g on g.public_id = l.group_id
 where l.source_id = ? and l.group_id = ?`, []any{sourceId, groupId})
	if err != nil {
		return GroupLink{}, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var l GroupLink
	if rows.Next() {
		if err := rows.Scan(&l.GroupId, &l.DisplayName, &l.ExternalId); err != nil {
			return GroupLink{}, errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return GroupLink{}, errors.Wrap(ctx, err, op)
	}
	if l.GroupId == "" {
		return GroupLink{}, ErrNotFound
	}
	return l, nil
}

// GroupHasRoles reports whether any role has the group as a principal, so that
// deleting the group would change who holds that role.
func (r *Repository) GroupHasRoles(ctx context.Context, groupId string) (bool, error) {
	const op = "scimstore.(Repository).GroupHasRoles"
	n, err := r.count(ctx, `select count(*) from iam_group_role where principal_id = ?`, []any{groupId})
	if err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	return n != 0, nil
}
