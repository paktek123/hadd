// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimstore

import (
	"context"
	"strings"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/scim/scimfilter"
)

// maxPage is the largest page a list returns.
const maxPage = 200

// UserFilterAttributes and GroupFilterAttributes are the attributes a list can
// be filtered by, to pass to scimfilter.Parse.
var (
	UserFilterAttributes  = []string{"userName", "externalId"}
	GroupFilterAttributes = []string{"displayName", "externalId"}
)

// GroupLink is a group a source manages.
type GroupLink struct {
	GroupId     string
	DisplayName string
	ExternalId  string
}

// page turns SCIM paging values, a one based start and a count, into a limit
// and an offset. A count of zero asks for the total only.
func page(start, count int) (limit, offset int) {
	return min(max(count, 0), maxPage), max(start, 1) - 1
}

// ListUsers returns one page of the users the source manages and the total
// number that match. A nil filter matches all. A filter this method does not
// support is refused, never ignored.
func (r *Repository) ListUsers(ctx context.Context, sourceId string, filter *scimfilter.Filter, start, count int) ([]UserLink, int, error) {
	const op = "scimstore.(Repository).ListUsers"
	if sourceId == "" {
		return nil, 0, errors.New(ctx, errors.InvalidParameter, op, "missing source id")
	}
	where, args := "source_id = ?", []any{sourceId}
	if filter != nil {
		switch {
		case strings.EqualFold(filter.Attribute, "userName"):
			// userName is not case sensitive (RFC 7643 section 4.1.1).
			where += " and lower(user_name) = lower(?)"
		case strings.EqualFold(filter.Attribute, "externalId"):
			where += " and external_id = ?"
		default:
			return nil, 0, scimfilter.ErrUnsupported
		}
		args = append(args, filter.Value)
	}
	total, err := r.count(ctx, "select count(*) from scim_user_link where "+where, args)
	if err != nil {
		return nil, 0, errors.Wrap(ctx, err, op)
	}
	limit, offset := page(start, count)
	rows, err := r.reader.Query(ctx, "select user_id, account_id, user_name, coalesce(external_id, '') from scim_user_link where "+
		where+" order by create_time, user_id limit ? offset ?", append(args, limit, offset))
	if err != nil {
		return nil, 0, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var out []UserLink
	for rows.Next() {
		var l UserLink
		if err := rows.Scan(&l.UserId, &l.AccountId, &l.UserName, &l.ExternalId); err != nil {
			return nil, 0, errors.Wrap(ctx, err, op)
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, errors.Wrap(ctx, err, op)
	}
	return out, total, nil
}

// ListGroups is ListUsers for the groups the source manages.
func (r *Repository) ListGroups(ctx context.Context, sourceId string, filter *scimfilter.Filter, start, count int) ([]GroupLink, int, error) {
	const op = "scimstore.(Repository).ListGroups"
	if sourceId == "" {
		return nil, 0, errors.New(ctx, errors.InvalidParameter, op, "missing source id")
	}
	const from = " from scim_group_link l join iam_group g on g.public_id = l.group_id where "
	where, args := "l.source_id = ?", []any{sourceId}
	if filter != nil {
		switch {
		case strings.EqualFold(filter.Attribute, "displayName"):
			where += " and lower(g.name) = lower(?)"
		case strings.EqualFold(filter.Attribute, "externalId"):
			where += " and l.external_id = ?"
		default:
			return nil, 0, scimfilter.ErrUnsupported
		}
		args = append(args, filter.Value)
	}
	total, err := r.count(ctx, "select count(*)"+from+where, args)
	if err != nil {
		return nil, 0, errors.Wrap(ctx, err, op)
	}
	limit, offset := page(start, count)
	rows, err := r.reader.Query(ctx, "select l.group_id, coalesce(g.name, ''), coalesce(l.external_id, '')"+from+
		where+" order by l.create_time, l.group_id limit ? offset ?", append(args, limit, offset))
	if err != nil {
		return nil, 0, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var out []GroupLink
	for rows.Next() {
		var l GroupLink
		if err := rows.Scan(&l.GroupId, &l.DisplayName, &l.ExternalId); err != nil {
			return nil, 0, errors.Wrap(ctx, err, op)
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, errors.Wrap(ctx, err, op)
	}
	return out, total, nil
}

func (r *Repository) count(ctx context.Context, query string, args []any) (int, error) {
	rows, err := r.reader.Query(ctx, query, args)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var n int
	if rows.Next() {
		if err := rows.Scan(&n); err != nil {
			return 0, err
		}
	}
	return n, rows.Err()
}
