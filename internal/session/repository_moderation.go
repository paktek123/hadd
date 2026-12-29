// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session

import (
	"context"

	"github.com/paktek123/hadd/internal/errors"
)

// AssignModerationWorker records the one worker of a session that needs a
// moderator. moderated is false, and nothing is recorded, for any other
// session.
func (r *Repository) AssignModerationWorker(ctx context.Context, sessionId, workerId string) (moderated bool, err error) {
	const op = "session.(Repository).AssignModerationWorker"
	switch {
	case sessionId == "":
		return false, errors.New(ctx, errors.InvalidParameter, op, "missing session id")
	case workerId == "":
		return false, errors.New(ctx, errors.InvalidParameter, op, "missing worker id")
	}
	rows, err := r.writer.Exec(ctx, `update session_moderation set worker_id = ? where session_id = ?`, []any{workerId, sessionId})
	if err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	return rows > 0, nil
}

// IsModerated says whether every connection of the session needs an attached
// moderator.
func (r *Repository) IsModerated(ctx context.Context, sessionId string) (bool, error) {
	const op = "session.(Repository).IsModerated"
	if sessionId == "" {
		return false, errors.New(ctx, errors.InvalidParameter, op, "missing session id")
	}
	rows, err := r.reader.Query(ctx, `select 1 from session_moderation where session_id = ?`, []any{sessionId})
	if err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	found := rows.Next()
	if err := rows.Err(); err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	return found, nil
}

// UnmoderatedConnections returns, for each of the sessions that needs a
// moderator and has none attached, the ids of its open connections. Those
// connections must end.
func (r *Repository) UnmoderatedConnections(ctx context.Context, sessionIds []string) (map[string][]string, error) {
	const op = "session.(Repository).UnmoderatedConnections"
	if len(sessionIds) == 0 {
		return nil, nil
	}
	rows, err := r.reader.Query(ctx, `
select c.session_id, c.public_id
  from session_connection c
  join session_moderation m on m.session_id = c.session_id
 where c.closed_reason is null
   and c.session_id in (?)
   and (m.moderator_until is null or m.moderator_until <= now())`, []any{sessionIds})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	found := map[string][]string{}
	for rows.Next() {
		var sessionId, connectionId string
		if err := rows.Scan(&sessionId, &connectionId); err != nil {
			return nil, errors.Wrap(ctx, err, op)
		}
		found[sessionId] = append(found[sessionId], connectionId)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return found, nil
}
