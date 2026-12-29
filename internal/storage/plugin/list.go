// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"
	"fmt"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/db/timestamp"
	"github.com/paktek123/hadd/internal/errors"
)

// listPage returns at most limit buckets of the scopes, without secrets, and
// the time of the read. Without updatedAfter they are ordered newest first by
// create time. With it, only buckets updated after that time are returned,
// ordered by update time. after is the last item of the previous page.
func (r *Repository) listPage(ctx context.Context, scopeIds []string, updatedAfter time.Time, after *StorageBucket, limit int) ([]*StorageBucket, time.Time, error) {
	const op = "plugin.(Repository).listPage"
	switch {
	case len(scopeIds) == 0:
		return nil, time.Time{}, errors.New(ctx, errors.InvalidParameter, op, "missing scope ids")
	case limit < 1:
		return nil, time.Time{}, errors.New(ctx, errors.InvalidParameter, op, "missing limit")
	}
	column := "create_time"
	where, args := "scope_id in (?)", []any{scopeIds}
	if !updatedAfter.IsZero() {
		column = "update_time"
		where += " and update_time > ?"
		args = append(args, timestamp.New(updatedAfter))
	}
	if after != nil {
		at := after.GetCreateTime()
		if !updatedAfter.IsZero() {
			at = after.GetUpdateTime()
		}
		where += fmt.Sprintf(" and (%s, public_id) < (?, ?)", column)
		args = append(args, at, after.GetPublicId())
	}

	var buckets []*StorageBucket
	var now time.Time
	if _, err := r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(read db.Reader, _ db.Writer) error {
		buckets = nil
		if err := read.SearchWhere(ctx, &buckets, where, args,
			db.WithOrder(column+" desc, public_id desc"), db.WithLimit(limit)); err != nil {
			return err
		}
		var err error
		now, err = read.Now(ctx)
		return err
	}); err != nil {
		return nil, time.Time{}, errors.Wrap(ctx, err, op)
	}
	return buckets, now, nil
}

// listDeletedIds returns the ids of the storage buckets deleted since the time,
// and the time of the read.
func (r *Repository) listDeletedIds(ctx context.Context, since time.Time) ([]string, time.Time, error) {
	const op = "plugin.(Repository).listDeletedIds"
	var ids []string
	var now time.Time
	if _, err := r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(read db.Reader, _ db.Writer) error {
		var deleted []*deletedStorageBucket
		if err := read.SearchWhere(ctx, &deleted, "delete_time >= ?", []any{timestamp.New(since)}, db.WithLimit(-1)); err != nil {
			return err
		}
		ids = nil
		for _, d := range deleted {
			ids = append(ids, d.PublicId)
		}
		var err error
		now, err = read.Now(ctx)
		return err
	}); err != nil {
		return nil, time.Time{}, errors.Wrap(ctx, err, op)
	}
	return ids, now, nil
}

// estimatedCount returns the database's estimate of the number of storage
// buckets.
func (r *Repository) estimatedCount(ctx context.Context) (int, error) {
	const op = "plugin.(Repository).estimatedCount"
	rows, err := r.reader.Query(ctx, "select reltuples::bigint from pg_class where oid = 'storage_plugin_storage_bucket'::regclass", nil)
	if err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var count int
	for rows.Next() {
		if err := r.reader.ScanRows(ctx, rows, &count); err != nil {
			return 0, errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	return count, nil
}
