// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"

	"github.com/paktek123/hadd/internal/errors"
)

// unprovisionedQuery finds a SCIM source of the auth method that requires
// provisioned users and did not provision the user of this account. An account
// that does not exist yet has no such user.
const unprovisionedQuery = `
select 1 from scim_source s
 where s.auth_method_id = ?
   and s.require_provisioned_users
   and not exists (
     select 1
       from auth_oidc_account c
       join auth_account a on a.public_id = c.public_id
       join scim_user_link l on l.user_id = a.iam_user_id
       join scim_source ls on ls.public_id = l.source_id and ls.auth_method_id = s.auth_method_id
      where c.auth_method_id = s.auth_method_id
        and c.issuer = ? and c.subject = ?
   )`

// refuseUnprovisioned runs before the account of a sign-in is created or
// updated. An account created here for a person SCIM has not provisioned yet
// would make the later SCIM create fail. The database refuses the auth token as
// well.
func (r *Repository) refuseUnprovisioned(ctx context.Context, authMethodId, issuer, subject string) error {
	const op = "oidc.(Repository).refuseUnprovisioned"
	rows, err := r.reader.Query(ctx, unprovisionedQuery, []any{authMethodId, issuer, subject})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	refused := rows.Next()
	if err := rows.Err(); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if refused {
		return errors.New(ctx, errors.Forbidden, op, "only users provisioned by SCIM can sign in with this auth method")
	}
	return nil
}
