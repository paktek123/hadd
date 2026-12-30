// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samlstore

import (
	"context"
	stderrors "errors"
	"strings"
	"time"

	"github.com/hashicorp/go-bexpr"
	"github.com/mitchellh/pointerstructure"
	"github.com/paktek123/hadd/internal/auth"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/db/timestamp"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/types/resource"
)

const managedGroupPrefix = "mgsaml"

// The fields of a managed group that can be updated.
const (
	NameField        = "Name"
	DescriptionField = "Description"
	FilterField      = "Filter"
)

var _ auth.ManagedGroup = (*ManagedGroup)(nil)

// ManagedGroup is a stored SAML managed group. Its members are the accounts
// whose groups matched Filter when they last signed in.
type ManagedGroup struct {
	PublicId     string
	AuthMethodId string
	Name         string // optional
	Description  string // optional
	Filter       string
	CreateTime   *timestamp.Timestamp
	UpdateTime   *timestamp.Timestamp
	Version      uint32
}

func (g *ManagedGroup) GetPublicId() string                 { return g.PublicId }
func (g *ManagedGroup) GetAuthMethodId() string             { return g.AuthMethodId }
func (g *ManagedGroup) GetName() string                     { return g.Name }
func (g *ManagedGroup) GetDescription() string              { return g.Description }
func (g *ManagedGroup) GetCreateTime() *timestamp.Timestamp { return g.CreateTime }
func (g *ManagedGroup) GetUpdateTime() *timestamp.Timestamp { return g.UpdateTime }
func (g *ManagedGroup) GetVersion() uint32                  { return g.Version }
func (g *ManagedGroup) GetResourceType() resource.Type      { return resource.ManagedGroup }

func validFilter(f string) bool {
	if strings.TrimSpace(f) == "" {
		return false
	}
	_, err := bexpr.CreateEvaluator(f)
	return err == nil
}

// CreateManagedGroup stores a managed group of a method that has a groups
// attribute.
func (r *Repository) CreateManagedGroup(ctx context.Context, authMethodId, name, description, filter string) (*ManagedGroup, error) {
	const op = "samlstore.(Repository).CreateManagedGroup"
	switch {
	case authMethodId == "":
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing auth method id")
	case !validFilter(filter):
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing or invalid filter")
	}
	m, err := r.LookupAuthMethod(ctx, authMethodId)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if m.GroupsAttribute == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "the auth method has no groups attribute")
	}
	id, err := db.NewPublicId(ctx, managedGroupPrefix)
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	_, err = r.writer.Exec(ctx, `insert into auth_saml_managed_group (public_id, auth_method_id, name, description, filter) values (?, ?, ?, ?, ?)`,
		[]any{id, authMethodId, nullable(name), nullable(description), filter})
	switch {
	case errors.IsUniqueError(err):
		return nil, errors.New(ctx, errors.NotUnique, op, "the name is already in use")
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	}
	return r.LookupManagedGroup(ctx, id)
}

const selectManagedGroups = `
select public_id, auth_method_id, coalesce(name, ''), coalesce(description, ''), filter, create_time, update_time, version
  from auth_saml_managed_group
 where `

func queryManagedGroups(ctx context.Context, rd db.Reader, rest string, args []any) ([]*ManagedGroup, error) {
	rows, err := rd.Query(ctx, selectManagedGroups+rest, args)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ManagedGroup
	for rows.Next() {
		g := &ManagedGroup{CreateTime: new(timestamp.Timestamp), UpdateTime: new(timestamp.Timestamp)}
		if err := rows.Scan(&g.PublicId, &g.AuthMethodId, &g.Name, &g.Description, &g.Filter, g.CreateTime, g.UpdateTime, &g.Version); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// LookupManagedGroup returns the managed group, or nil if there is none.
func (r *Repository) LookupManagedGroup(ctx context.Context, id string) (*ManagedGroup, error) {
	const op = "samlstore.(Repository).LookupManagedGroup"
	if id == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing id")
	}
	groups, err := queryManagedGroups(ctx, r.reader, "public_id = ?", []any{id})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	if len(groups) == 0 {
		return nil, nil
	}
	return groups[0], nil
}

// UpdateManagedGroup changes the named fields of the group at the version. It
// returns nil if there is no group at that version. Members change at their
// next sign-in.
func (r *Repository) UpdateManagedGroup(ctx context.Context, g ManagedGroup, version uint32, fields []string) (*ManagedGroup, error) {
	const op = "samlstore.(Repository).UpdateManagedGroup"
	if g.PublicId == "" || version == 0 || len(fields) == 0 {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "id, version and fields are required")
	}
	var set []string
	var args []any
	for _, f := range fields {
		switch {
		case strings.EqualFold(f, NameField):
			set, args = append(set, "name = ?"), append(args, nullable(g.Name))
		case strings.EqualFold(f, DescriptionField):
			set, args = append(set, "description = ?"), append(args, nullable(g.Description))
		case strings.EqualFold(f, FilterField):
			if !validFilter(g.Filter) {
				return nil, errors.New(ctx, errors.InvalidParameter, op, "missing or invalid filter")
			}
			set, args = append(set, "filter = ?"), append(args, g.Filter)
		default:
			return nil, errors.New(ctx, errors.InvalidFieldMask, op, f)
		}
	}
	args = append(args, g.PublicId, version)
	n, err := r.writer.Exec(ctx, "update auth_saml_managed_group set "+strings.Join(set, ", ")+" where public_id = ? and version = ?", args)
	switch {
	case errors.IsUniqueError(err):
		return nil, errors.New(ctx, errors.NotUnique, op, "the name is already in use")
	case err != nil:
		return nil, errors.Wrap(ctx, err, op)
	case n != 1:
		return nil, nil
	}
	return r.LookupManagedGroup(ctx, g.PublicId)
}

// DeleteManagedGroup deletes the group and reports the number deleted.
func (r *Repository) DeleteManagedGroup(ctx context.Context, id string) (int, error) {
	const op = "samlstore.(Repository).DeleteManagedGroup"
	if id == "" {
		return 0, errors.New(ctx, errors.InvalidParameter, op, "missing id")
	}
	n, err := r.writer.Exec(ctx, `delete from auth_saml_managed_group where public_id = ?`, []any{id})
	if err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	return n, nil
}

// ListMemberIds returns the ids of the accounts in the group.
func (r *Repository) ListMemberIds(ctx context.Context, managedGroupId string) ([]string, error) {
	const op = "samlstore.(Repository).ListMemberIds"
	if managedGroupId == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing id")
	}
	rows, err := r.reader.Query(ctx, `select member_id from auth_saml_managed_group_member_account where managed_group_id = ? order by member_id`, []any{managedGroupId})
	if err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, errors.Wrap(ctx, err, op)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Wrap(ctx, err, op)
	}
	return ids, nil
}

// SetMemberships makes the account a member of exactly the managed groups of
// its auth method whose filter matches groups. A nil groups means the
// assertion did not carry the attribute: no filter then matches, so that a
// filter such as `"x" not in "/groups"` grants nothing on a missing attribute.
func (r *Repository) SetMemberships(ctx context.Context, authMethodId, accountId string, groups []string) error {
	const op = "samlstore.(Repository).SetMemberships"
	if authMethodId == "" || accountId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "auth method and account are required")
	}
	data := map[string]any{}
	if groups != nil {
		data["groups"] = groups
	}
	_, err := r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(rd db.Reader, w db.Writer) error {
		// Concurrent sign-ins of one account take turns.
		n, err := w.Exec(ctx, `update auth_saml_account set email = email where public_id = ? and auth_method_id = ?`, []any{accountId, authMethodId})
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New(ctx, errors.RecordNotFound, op, "no such account")
		}
		all, err := queryManagedGroups(ctx, rd, "auth_method_id = ?", []any{authMethodId})
		if err != nil {
			return err
		}
		if _, err := w.Exec(ctx, `delete from auth_saml_managed_group_member_account where member_id = ?`, []any{accountId}); err != nil {
			return err
		}
		for _, g := range all {
			eval, err := bexpr.CreateEvaluator(g.Filter)
			if err != nil {
				return errors.New(ctx, errors.Internal, op, "a stored filter cannot be parsed")
			}
			match, err := eval.Evaluate(data)
			switch {
			case stderrors.Is(err, pointerstructure.ErrNotFound):
				continue
			case err != nil:
				return errors.New(ctx, errors.Internal, op, "a filter cannot be evaluated")
			case !match:
				continue
			}
			if _, err := w.Exec(ctx, `insert into auth_saml_managed_group_member_account (managed_group_id, member_id) values (?, ?)`,
				[]any{g.PublicId, accountId}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}

// ListManagedGroupsPage returns up to limit groups of the method, newest
// first, starting after the item if one is given, with the time of the read.
func (r *Repository) ListManagedGroupsPage(ctx context.Context, authMethodId string, limit int, after auth.ManagedGroup) ([]*ManagedGroup, time.Time, error) {
	const op = "samlstore.(Repository).ListManagedGroupsPage"
	if authMethodId == "" || limit < 1 {
		return nil, time.Time{}, errors.New(ctx, errors.InvalidParameter, op, "auth method and limit are required")
	}
	where, args := "auth_method_id = ?", []any{authMethodId}
	if after != nil {
		where += " and (create_time, public_id) < (?, ?)"
		args = append(args, after.GetCreateTime(), after.GetPublicId())
	}
	args = append(args, limit)
	return r.listManagedGroups(ctx, where+" order by create_time desc, public_id desc limit ?", args)
}

// ListManagedGroupsUpdated is ListManagedGroupsPage for the groups updated
// after a time, most recently updated first.
func (r *Repository) ListManagedGroupsUpdated(ctx context.Context, authMethodId string, updatedAfter time.Time, limit int, after pageItem) ([]*ManagedGroup, time.Time, error) {
	const op = "samlstore.(Repository).ListManagedGroupsUpdated"
	if authMethodId == "" || limit < 1 || updatedAfter.IsZero() {
		return nil, time.Time{}, errors.New(ctx, errors.InvalidParameter, op, "auth method, time and limit are required")
	}
	where, args := "auth_method_id = ? and update_time > ?", []any{authMethodId, timestamp.New(updatedAfter)}
	if after != nil {
		where += " and (update_time, public_id) < (?, ?)"
		args = append(args, after.GetUpdateTime(), after.GetPublicId())
	}
	args = append(args, limit)
	return r.listManagedGroups(ctx, where+" order by update_time desc, public_id desc limit ?", args)
}

func (r *Repository) listManagedGroups(ctx context.Context, rest string, args []any) ([]*ManagedGroup, time.Time, error) {
	const op = "samlstore.(Repository).listManagedGroups"
	var out []*ManagedGroup
	var now time.Time
	if _, err := r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(rd db.Reader, _ db.Writer) error {
		var err error
		if out, err = queryManagedGroups(ctx, rd, rest, args); err != nil {
			return err
		}
		now, err = rd.Now(ctx)
		return err
	}); err != nil {
		return nil, time.Time{}, errors.Wrap(ctx, err, op)
	}
	return out, now, nil
}

func (r *Repository) listDeletedManagedGroupIds(ctx context.Context, since time.Time) ([]string, time.Time, error) {
	const op = "samlstore.(Repository).listDeletedManagedGroupIds"
	var ids []string
	var now time.Time
	if _, err := r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(rd db.Reader, _ db.Writer) error {
		ids = nil
		rows, err := rd.Query(ctx, `select public_id from auth_saml_managed_group_deleted where delete_time >= ?`, []any{timestamp.New(since)})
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
		now, err = rd.Now(ctx)
		return err
	}); err != nil {
		return nil, time.Time{}, errors.Wrap(ctx, err, op)
	}
	return ids, now, nil
}

func (r *Repository) estimatedManagedGroupCount(ctx context.Context) (int, error) {
	const op = "samlstore.(Repository).estimatedManagedGroupCount"
	rows, err := r.reader.Query(ctx, `select coalesce(sum(reltuples::bigint), 0) from pg_class where oid in ('auth_saml_managed_group'::regclass)`, nil)
	if err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	defer rows.Close()
	var count int
	for rows.Next() {
		if err := rows.Scan(&count); err != nil {
			return 0, errors.Wrap(ctx, err, op)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, errors.Wrap(ctx, err, op)
	}
	return count, nil
}
