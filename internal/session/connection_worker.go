// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"database/sql"

	"github.com/paktek123/hadd/internal/errors"
)

// ConnectionsOnlyOnWorker reports whether the session has a connection
// authorized on the worker and none authorized on any other.
func (r *Repository) ConnectionsOnlyOnWorker(ctx context.Context, sessionId, workerId string) (bool, error) {
	const op = "session.(Repository).ConnectionsOnlyOnWorker"
	if sessionId == "" || workerId == "" {
		return false, errors.New(ctx, errors.InvalidParameter, op, "missing session id or worker id")
	}
	rows, err := r.reader.Query(ctx, `
		select 1
		 where exists (select 1 from session_connection
		                where session_id = @session_id and worker_id = @worker_id)
		   and not exists (select 1 from session_connection
		                    where session_id = @session_id and worker_id is distinct from @worker_id)`,
		[]any{sql.Named("session_id", sessionId), sql.Named("worker_id", workerId)})
	if err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	only := rows.Next()
	if err := rows.Err(); err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	return only, nil
}
