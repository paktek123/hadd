// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package registry creates the recording_session record of a recorded ssh or
// rdp session and marks it available once uploaded, following the owner decision on #916. The caller names only the
// session and the worker; the user, target and storage bucket are read from
// the database.
package registry

import (
	"context"
	"database/sql"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

// connectionsOfWorker holds when the session has a connection authorized on
// the worker and none authorized on any other. A session spread over several
// workers can not be registered.
const connectionsOfWorker = `
	exists (select 1 from session_connection c
	         where c.session_id = s.public_id and c.worker_id = @worker_id)
	and not exists (select 1 from session_connection c
	         where c.session_id = s.public_id and c.worker_id is distinct from @worker_id)`

// sessionNotEnding holds when the session was never canceling or terminated.
// A session does not leave those states.
const sessionNotEnding = `
	not exists (select 1 from session_state st
	             where st.session_id = s.public_id and st.state in ('canceling', 'terminated'))`

// bucketUnchanged holds when the target had its current storage bucket for the
// whole life of the session, so the recorded bucket is the one the worker was
// given.
const bucketUnchanged = `
	not exists (select 1 from (
	               select public_id, storage_bucket_id, valid_range from target_ssh_hst
	                union all
	               select public_id, storage_bucket_id, valid_range from target_rdp_hst
	             ) h
	             where h.public_id = t.public_id
	               and h.valid_range && tstzrange(s.create_time, current_timestamp, '[]')
	               and h.storage_bucket_id is distinct from t.storage_bucket_id)`

const insertRecording = `
insert into recording_session (public_id, storage_bucket_id, session_id, target_org_id)
select @public_id, t.storage_bucket_id, s.public_id, p.parent_id
  from session s
  join (
         select public_id, enable_session_recording, storage_bucket_id from target_ssh
          union all
         select public_id, enable_session_recording, storage_bucket_id from target_rdp
       ) t on t.public_id = s.target_id
  join iam_scope p on p.public_id = s.project_id
 where s.public_id = @session_id
   and t.enable_session_recording
   and t.storage_bucket_id is not null
   and ` + connectionsOfWorker + `
   and ` + sessionNotEnding + `
   and ` + bucketUnchanged + `
on conflict (session_id) do nothing
returning public_id`

const lookupRecording = `
select r.public_id
  from recording_session r
  join session s on s.public_id = r.session_id
 where s.public_id = @session_id
   and r.state = 'started'
   and ` + connectionsOfWorker + `
   and ` + sessionNotEnding

const completeRecording = `
update recording_session r
   set state = 'available'
  from session s
 where r.session_id = s.public_id
   and s.public_id = @session_id
   and r.state = 'started'
   and ` + connectionsOfWorker + `
returning r.public_id`

// lookupCompleted makes a repeated report succeed without a second change.
const lookupCompleted = `
select r.public_id
  from recording_session r
  join session s on s.public_id = r.session_id
 where s.public_id = @session_id
   and r.state = 'available'
   and ` + connectionsOfWorker

// Complete moves the recording of sessionId from started to available and
// returns its id. Calling it again returns the same id and changes nothing.
// The session may have ended by then. workerId must come from the
// authenticated identity of the calling worker, as for Register.
//
// It is refused, with one error that does not say why, when the session has no
// recording or its connections are not all authorized on that worker.
func Complete(ctx context.Context, r db.Reader, sessionId, workerId string) (string, error) {
	const op = "registry.Complete"
	if r == nil || sessionId == "" || workerId == "" {
		return "", errors.New(ctx, errors.InvalidParameter, op, "missing database, session id or worker id")
	}
	args := []any{sql.Named("session_id", sessionId), sql.Named("worker_id", workerId)}
	for _, query := range []string{completeRecording, lookupCompleted} {
		got, err := queryId(ctx, r, query, args)
		if err != nil {
			return "", errors.Wrap(ctx, err, op, errors.WithMsg("completing session recording"))
		}
		if got != "" {
			return got, nil
		}
	}
	return "", errors.New(ctx, errors.Forbidden, op, "recording completion refused")
}

// Register creates the record, in the started state, for the recording of
// sessionId and returns its id. Calling it again returns the same id while the
// recording is still started. workerId must come from the authenticated
// identity of the calling worker, never from a value the worker sent.
//
// It is refused, with one error that does not say why, when the session does
// not exist, is canceling or terminated, its target does not record or changed
// its storage bucket since the session was created, or its connections are not
// all authorized on that worker.
func Register(ctx context.Context, r db.Reader, sessionId, workerId string) (string, error) {
	const op = "registry.Register"
	if r == nil || sessionId == "" || workerId == "" {
		return "", errors.New(ctx, errors.InvalidParameter, op, "missing database, session id or worker id")
	}
	id, err := db.NewPublicId(ctx, globals.SessionRecordingPrefix)
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	args := []any{sql.Named("public_id", id), sql.Named("session_id", sessionId), sql.Named("worker_id", workerId)}
	for _, q := range []struct {
		query string
		args  []any
	}{{insertRecording, args}, {lookupRecording, args[1:]}} {
		got, err := queryId(ctx, r, q.query, q.args)
		if err != nil {
			return "", errors.Wrap(ctx, err, op, errors.WithMsg("registering session recording"))
		}
		if got != "" {
			return got, nil
		}
	}
	return "", errors.New(ctx, errors.Forbidden, op, "recording registration refused")
}

// queryId returns the first column of the first row, or "" for no rows.
func queryId(ctx context.Context, r db.Reader, query string, args []any) (string, error) {
	rows, err := r.Query(ctx, query, args)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var id string
	if rows.Next() {
		if err := rows.Scan(&id); err != nil {
			return "", err
		}
	}
	return id, rows.Err()
}
