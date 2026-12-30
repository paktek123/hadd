// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package target

import (
	"context"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

// moderationHolder is a target whose sessions can be made to need an attached
// moderator. The database copies the requirement to each session when it is
// made.
type moderationHolder interface {
	GetRequireModerator() bool
	SetRequireModerator(bool)
}

// hydrateModeration sets on each target that can require a moderator whether it
// does.
func hydrateModeration(ctx context.Context, reader db.Reader, targets ...Target) error {
	const op = "target.hydrateModeration"
	holders := map[string]moderationHolder{}
	var ids []string
	for _, t := range targets {
		if h, ok := t.(moderationHolder); ok {
			h.SetRequireModerator(false)
			holders[t.GetPublicId()] = h
			ids = append(ids, t.GetPublicId())
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := reader.Query(ctx, `select target_id from target_moderation_requirement where target_id in (?)`, []any{ids})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return errors.Wrap(ctx, err, op)
		}
		if h := holders[id]; h != nil {
			h.SetRequireModerator(true)
		}
	}
	if err := rows.Err(); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}

// storeModerationRequirement sets or removes the requirement of a target.
func storeModerationRequirement(ctx context.Context, w db.Writer, targetId string, required bool) error {
	const op = "target.storeModerationRequirement"
	statement := `delete from target_moderation_requirement where target_id = ?`
	if required {
		statement = `insert into target_moderation_requirement (target_id) values (?) on conflict (target_id) do nothing`
	}
	if _, err := w.Exec(ctx, statement, []any{targetId}); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}
