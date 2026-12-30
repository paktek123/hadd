// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package records reads registered session recordings, for the get and list
// API. It writes nothing.
package records

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/db/timestamp"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/pagination"
	"github.com/paktek123/hadd/internal/types/resource"
)

// Recording is a registered session recording, with the values its user and
// target had when it was created.
type Recording struct {
	PublicId        string
	StorageBucketId string
	// ScopeId is the scope of the storage bucket, which the recording belongs
	// to and where grants on it are checked.
	ScopeId      string
	SessionId    string // empty once the session is deleted
	State        string
	ErrorDetails string // set only when the state is unknown
	Endpoint     string
	BytesUp      uint64
	BytesDown    uint64

	CreateTime, UpdateTime   *timestamp.Timestamp
	StartTime, EndTime       *timestamp.Timestamp // nil when unknown
	RetainUntil, DeleteAfter *timestamp.Timestamp // nil when unset
	User                     User
	Target                   Target
	// MaskingRuleSetHashes are the hashes of the masking rule sets given to a
	// worker for the session, "" for none. Empty when unknown.
	MaskingRuleSetHashes []string
}

// User is the user of the recorded session.
type User struct {
	Id, Name, Description string
	Scope                 Scope
}

// Target is the target of the recorded session.
type Target struct {
	Id, Name, Description  string
	Type                   string // "ssh" or "rdp"
	DefaultPort            uint32
	SessionMaxSeconds      uint32
	SessionConnectionLimit int32
	WorkerFilter           string
	EgressWorkerFilter     string
	IngressWorkerFilter    string
	Scope                  Scope
}

// Scope is a scope as it was when the recording was created.
type Scope struct {
	Id, Type, Name, Description, ParentId string
}

// GetPublicId returns the recording id.
func (r *Recording) GetPublicId() string { return r.PublicId }

// GetCreateTime returns when the recording was registered.
func (r *Recording) GetCreateTime() *timestamp.Timestamp { return r.CreateTime }

// GetUpdateTime returns when the recording last changed.
func (r *Recording) GetUpdateTime() *timestamp.Timestamp { return r.UpdateTime }

// GetResourceType returns resource.SessionRecording.
func (r *Recording) GetResourceType() resource.Type { return resource.SessionRecording }

// GetVersion, GetName and GetDescription complete boundary.Resource; a
// recording has none of them.
func (r *Recording) GetVersion() uint32     { return 0 }
func (r *Recording) GetName() string        { return "" }
func (r *Recording) GetDescription() string { return "" }

// Repository reads session recordings.
type Repository struct {
	reader db.Reader
	writer db.Writer
}

// NewRepository returns a Repository. The writer is used for read transactions
// only.
func NewRepository(ctx context.Context, r db.Reader, w db.Writer) (*Repository, error) {
	const op = "records.NewRepository"
	if r == nil || w == nil {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing database reader or writer")
	}
	return &Repository{reader: r, writer: w}, nil
}

const selectRecordings = `
select r.public_id, r.storage_bucket_id, r.storage_bucket_scope_id, coalesce(r.session_id, ''),
       r.state, case when r.state = 'unknown' then r.error_details else '' end, coalesce(r.endpoint, ''),
       coalesce((select sum(c.bytes_up) from recording_connection c where c.recording_session_id = r.public_id), 0),
       coalesce((select sum(c.bytes_down) from recording_connection c where c.recording_session_id = r.public_id), 0),
       r.create_time, r.update_time, r.start_time, r.end_time, r.retain_until, r.delete_after,
       r.user_history_public_id, coalesce(r.user_history_name, ''), coalesce(r.user_history_description, ''),
       r.user_scope_history_public_id, r.user_scope_history_type, coalesce(r.user_scope_history_name, ''),
       coalesce(r.user_scope_history_description, ''), coalesce(r.user_scope_history_parent_id, ''),
       r.target_history_public_id, coalesce(r.target_history_name, ''), coalesce(r.target_history_description, ''),
       coalesce(r.target_history_default_port, 0), coalesce(r.target_history_session_max_seconds, 0),
       coalesce(r.target_history_session_connection_limit, 0), coalesce(r.target_history_worker_filter, ''),
       coalesce(r.target_history_egress_worker_filter, ''), coalesce(r.target_history_ingress_worker_filter, ''),
       r.target_scope_history_public_id, r.target_scope_history_type, coalesce(r.target_scope_history_name, ''),
       coalesce(r.target_scope_history_description, ''), coalesce(r.target_scope_history_parent_id, ''),
       r.target_history_type,
       (select string_agg(m.set_hash, ',' order by m.set_hash)
          from recording_session_masking m
         where m.recording_id = r.public_id)
  from session_recording_aggregate r
 where %s`

// Lookup returns the recording with id, which is a recording id or the id of
// the recorded session, deleted or not, or nil when there is none.
func (r *Repository) Lookup(ctx context.Context, id string) (*Recording, error) {
	const op = "records.(Repository).Lookup"
	if id == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing id")
	}
	got, _, err := r.query(ctx, "r.public_id = @id or r.public_id in (select public_id from recording_session where recorded_session_id = @id)", []any{sql.Named("id", id)})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if len(got) == 0 {
		return nil, nil
	}
	return got[0], nil
}

// RecordedSessionId returns the id of the session of the recording publicId,
// which is kept after the session is deleted. It is empty when unknown.
func (r *Repository) RecordedSessionId(ctx context.Context, publicId string) (string, error) {
	const op = "records.(Repository).RecordedSessionId"
	rows, err := r.reader.Query(ctx,
		"select coalesce(recorded_session_id, '') from recording_session where public_id = @id",
		[]any{sql.Named("id", publicId)})
	if err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var id string
	for rows.Next() {
		if err := rows.Scan(&id); err != nil {
			return "", errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return "", errors.Wrap(ctx, err, op)
	}
	return id, nil
}

// IsSshRecording reports whether the recording publicId was made on an ssh
// target.
func (r *Repository) IsSshRecording(ctx context.Context, publicId string) (bool, error) {
	const op = "records.(Repository).IsSshRecording"
	rows, err := r.reader.Query(ctx, `
select 1
  from recording_session r
  join target_ssh_hst h on h.history_id = r.target_hst_id
 where r.public_id = @id`,
		[]any{sql.Named("id", publicId)})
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

// list returns up to limit recordings of scopeIds, newest first. With a zero
// updatedAfter they are ordered by create time, otherwise they are those
// updated since and ordered by update time. after is the last item of the
// previous page, or nil.
func (r *Repository) list(ctx context.Context, scopeIds []string, updatedAfter time.Time, after pagination.Item, limit int) ([]*Recording, time.Time, error) {
	const op = "records.(Repository).list"
	if len(scopeIds) == 0 || limit < 1 {
		return nil, time.Time{}, errors.New(ctx, errors.InvalidParameter, op, "missing scope ids or limit")
	}
	column := "r.create_time"
	where := []string{"r.storage_bucket_scope_id in @scope_ids"}
	args := []any{sql.Named("scope_ids", scopeIds), sql.Named("limit", limit)}
	if !updatedAfter.IsZero() {
		column = "r.update_time"
		where = append(where, "r.update_time > @updated_after")
		args = append(args, sql.Named("updated_after", timestamp.New(updatedAfter)))
	}
	if after != nil {
		last := after.GetCreateTime()
		if !updatedAfter.IsZero() {
			last = after.GetUpdateTime()
		}
		where = append(where, fmt.Sprintf("(%s, r.public_id) < (@last_time, @last_id)", column))
		args = append(args, sql.Named("last_time", last), sql.Named("last_id", after.GetPublicId()))
	}
	clause := fmt.Sprintf("%s order by %s desc, r.public_id desc limit @limit", strings.Join(where, " and "), column)
	got, at, err := r.query(ctx, clause, args)
	if err != nil {
		return nil, time.Time{}, errors.Wrap(ctx, err, op)
	}
	return got, at, nil
}

// query returns the recordings that match where, with the time of the read
// transaction.
func (r *Repository) query(ctx context.Context, where string, args []any) ([]*Recording, time.Time, error) {
	var out []*Recording
	var at time.Time
	_, err := r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(rd db.Reader, _ db.Writer) error {
		out = nil
		rows, err := rd.Query(ctx, fmt.Sprintf(selectRecordings, where), args)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec := &Recording{}
			var created, updated time.Time
			var start, end, retain, remove sql.NullTime
			var masking sql.NullString // null when unknown
			u, t := &rec.User, &rec.Target
			if err := rows.Scan(
				&rec.PublicId, &rec.StorageBucketId, &rec.ScopeId, &rec.SessionId,
				&rec.State, &rec.ErrorDetails, &rec.Endpoint, &rec.BytesUp, &rec.BytesDown,
				&created, &updated, &start, &end, &retain, &remove,
				&u.Id, &u.Name, &u.Description,
				&u.Scope.Id, &u.Scope.Type, &u.Scope.Name, &u.Scope.Description, &u.Scope.ParentId,
				&t.Id, &t.Name, &t.Description, &t.DefaultPort, &t.SessionMaxSeconds,
				&t.SessionConnectionLimit, &t.WorkerFilter, &t.EgressWorkerFilter, &t.IngressWorkerFilter,
				&t.Scope.Id, &t.Scope.Type, &t.Scope.Name, &t.Scope.Description, &t.Scope.ParentId,
				&t.Type, &masking,
			); err != nil {
				return err
			}
			rec.CreateTime, rec.UpdateTime = timestamp.New(created), timestamp.New(updated)
			rec.StartTime, rec.EndTime = optionalTime(start), optionalTime(end)
			rec.RetainUntil, rec.DeleteAfter = optionalTime(retain), optionalTime(remove)
			if masking.Valid {
				// A hash has no comma, and no rule set is the empty string.
				rec.MaskingRuleSetHashes = strings.Split(masking.String, ",")
			}
			out = append(out, rec)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		at, err = rd.Now(ctx)
		return err
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	return out, at, nil
}

// optionalTime returns nil for an unset time. "infinity" columns are not used
// by the recording tables.
func optionalTime(t sql.NullTime) *timestamp.Timestamp {
	if !t.Valid {
		return nil
	}
	return timestamp.New(t.Time)
}

// deletedIds returns the ids of the recordings deleted since the given time.
func (r *Repository) deletedIds(ctx context.Context, since time.Time) ([]string, time.Time, error) {
	const op = "records.(Repository).deletedIds"
	var ids []string
	var at time.Time
	_, err := r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(rd db.Reader, _ db.Writer) error {
		ids = nil
		rows, err := rd.Query(ctx, "select public_id from recording_session_deleted where delete_time >= @since",
			[]any{sql.Named("since", since)})
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		at, err = rd.Now(ctx)
		return err
	})
	if err != nil {
		return nil, time.Time{}, errors.Wrap(ctx, err, op)
	}
	return ids, at, nil
}

// estimatedCount estimates how many recordings there are.
func (r *Repository) estimatedCount(ctx context.Context) (int, error) {
	const op = "records.(Repository).estimatedCount"
	rows, err := r.reader.Query(ctx,
		"select greatest(reltuples::bigint, 0) from pg_class where oid = 'recording_session'::regclass", nil)
	if err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var n int
	for rows.Next() {
		if err := rows.Scan(&n); err != nil {
			return 0, errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	return n, nil
}
