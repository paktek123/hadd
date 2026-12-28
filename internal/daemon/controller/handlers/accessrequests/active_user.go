// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"context"
	"errors"

	"github.com/paktek123/hadd/internal/db"
)

const activeUserQuery = `
select 1 from iam_user u
 where u.public_id = ?
   and not exists (select 1 from iam_user_deactivation d where d.user_id = u.public_id)`

var errUserLookup = errors.New("accessrequests: the user could not be read")

// ActiveUserLookup returns the UserActorResolver.ActiveUser that reads the
// database: true only for a user who exists and is not deactivated. A nil
// reader or a failed read is an error, which the resolver refuses.
func ActiveUserLookup(r db.Reader) func(context.Context, string) (bool, error) {
	return func(ctx context.Context, userId string) (bool, error) {
		if r == nil || userId == "" {
			return false, errUserLookup
		}
		rows, err := r.Query(ctx, activeUserQuery, []any{userId})
		if err != nil {
			return false, errUserLookup
		}
		defer rows.Close()
		found := rows.Next()
		if rows.Err() != nil {
			return false, errUserLookup
		}
		return found, nil
	}
}
