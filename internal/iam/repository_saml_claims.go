// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package iam

import (
	"context"

	"github.com/paktek123/hadd/internal/errors"
)

// LookupSamlAccountClaims returns what a SAML account's identity provider said
// about its owner, for use in grant templates and audit events.
func (r *Repository) LookupSamlAccountClaims(ctx context.Context, accountId string) (subject, email, fullName string, err error) {
	const op = "iam.(Repository).LookupSamlAccountClaims"
	rows, err := r.reader.Query(ctx, `select subject, coalesce(email, ''), coalesce(full_name, '') from auth_saml_account where public_id = ?`, []any{accountId})
	if err != nil {
		return "", "", "", errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	found := rows.Next()
	if found {
		if err := rows.Scan(&subject, &email, &fullName); err != nil {
			return "", "", "", errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return "", "", "", errors.Wrap(ctx, err, op)
	}
	if !found {
		return "", "", "", errors.New(ctx, errors.RecordNotFound, op, "account not found")
	}
	return subject, email, fullName, nil
}
