// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session

import (
	"context"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

// fetchKubernetesInjects reports whether the session is for a kubernetes target
// that injected a credential when the session was authorized.
func fetchKubernetesInjects(ctx context.Context, read db.Reader, sessionId string) (bool, error) {
	const op = "session.fetchKubernetesInjects"
	rows, err := read.Query(ctx, `
select injects_credential
  from session_kubernetes_upstream
 where session_id = ?`, []any{sessionId})
	if err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var injects bool
	if rows.Next() {
		if err := rows.Scan(&injects); err != nil {
			return false, errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	return injects, nil
}
