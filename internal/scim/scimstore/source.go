// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimstore

import (
	"context"

	"github.com/paktek123/hadd/internal/errors"
)

// SourceAuthMethod returns the scope of a source and the auth method it
// provisions.
func (r *Repository) SourceAuthMethod(ctx context.Context, sourceId string) (scopeId, authMethodId string, err error) {
	const op = "scimstore.(Repository).SourceAuthMethod"
	rows, err := r.reader.Query(ctx, `select scope_id, auth_method_id from scim_source where public_id = ?`, []any{sourceId})
	if err != nil {
		return "", "", errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	if rows.Next() {
		if err := rows.Scan(&scopeId, &authMethodId); err != nil {
			return "", "", errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return "", "", errors.Wrap(ctx, err, op)
	}
	if scopeId == "" {
		return "", "", ErrNotFound
	}
	return scopeId, authMethodId, nil
}
