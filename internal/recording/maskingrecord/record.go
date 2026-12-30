// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package maskingrecord keeps which masking rule set each session of a
// recording target was given (security decision 5 on #87). The database copies
// it to the recording record.
package maskingrecord

import (
	"context"
	"database/sql"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

const insertDelivery = `
insert into session_masking_delivery (session_id, set_hash)
select s.public_id, @set_hash
  from session s
 where s.public_id = @session_id
   and (exists (select 1 from target_ssh t
                 where t.public_id = s.target_id and t.enable_session_recording)
     or exists (select 1 from target_rdp t
                 where t.public_id = s.target_id and t.enable_session_recording))
on conflict do nothing`

// Delivered records that the masking rule set with setHash is being given to a
// worker for sessionId. An empty setHash means no masking rule set is. It does
// nothing for a session whose target does not record.
func Delivered(ctx context.Context, w db.Writer, sessionId, setHash string) error {
	const op = "maskingrecord.Delivered"
	if w == nil || sessionId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "missing database or session id")
	}
	if _, err := w.Exec(ctx, insertDelivery, []any{sql.Named("session_id", sessionId), sql.Named("set_hash", setHash)}); err != nil {
		return errors.New(ctx, errors.Io, op, "the masking of the session could not be recorded")
	}
	return nil
}
