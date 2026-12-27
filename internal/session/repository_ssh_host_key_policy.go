// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session

import (
	"context"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

// fetchSshHostKeyPolicy returns the host key policy stored with a session. A
// session of a target that is not an ssh target has none, and both values are
// empty.
func fetchSshHostKeyPolicy(ctx context.Context, read db.Reader, sessionId string) (keys, cas string, err error) {
	const op = "session.fetchSshHostKeyPolicy"
	rows, err := read.Query(ctx, `
select host_key_policy_keys, host_key_policy_cas
  from session_ssh_host_key_policy
 where session_id = ?`, []any{sessionId})
	if err != nil {
		return "", "", errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	if rows.Next() {
		if err := rows.Scan(&keys, &cas); err != nil {
			return "", "", errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return "", "", errors.Wrap(ctx, err, op)
	}
	return keys, cas, nil
}
