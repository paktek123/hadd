// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimsync applies changes a SCIM source asks for to hadd's own
// objects. No endpoint calls it: SCIM provisioning is not available.
//
// The caller must already have authenticated the source.
package scimsync

import (
	"context"
	stderrors "errors"
	"slices"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/scim/scimgrouppatch"
	"github.com/paktek123/hadd/internal/scim/scimstore"
)

// ErrNotManaged is returned for a change to a group or member the source does
// not manage.
var ErrNotManaged = stderrors.New("scimsync: not managed by this source")

// ChangeMembers applies the changes of one patch to a group the source
// manages, all of them or none.
//
// The source can add and remove only users it manages. Members it does not
// manage were added by someone else: a replace keeps them and a removal that
// names one is refused. A rename is stored in the same transaction as the
// member changes; of several, the last wins.
func ChangeMembers(ctx context.Context, store *scimstore.Repository, groups *iam.Repository, sourceId, groupId string, changes []scimgrouppatch.Change) error {
	const op = "scimsync.ChangeMembers"
	if store == nil || groups == nil || sourceId == "" || groupId == "" || len(changes) == 0 {
		return errors.New(ctx, errors.InvalidParameter, op, "repositories, source, group and changes are required")
	}
	switch err := store.ManagesGroup(ctx, sourceId, groupId); {
	case stderrors.Is(err, scimstore.ErrNotFound):
		return ErrNotManaged
	case err != nil:
		return errors.Wrap(ctx, err, op)
	}
	group, _, err := groups.LookupGroup(ctx, groupId)
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if group == nil {
		return ErrNotManaged
	}
	// Every member, without the list limit LookupGroup applies: a member left
	// out here would be removed by SetGroupMembers below. Listed after the
	// version is read, so a change in between is caught.
	current, err := groups.ListGroupMembers(ctx, groupId, iam.WithLimit(-1))
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}

	known := map[string]bool{}
	managed := func(userId string) (bool, error) {
		if m, ok := known[userId]; ok {
			return m, nil
		}
		_, err := store.LookupUser(ctx, sourceId, userId)
		switch {
		case stderrors.Is(err, scimstore.ErrNotFound):
			known[userId] = false
		case err != nil:
			return false, errors.Wrap(ctx, err, op)
		default:
			known[userId] = true
		}
		return known[userId], nil
	}

	var name string
	members := map[string]bool{}
	for _, m := range current {
		members[m.MemberId] = true
	}
	for _, c := range changes {
		switch c.Kind {
		case scimgrouppatch.AddMembers, scimgrouppatch.ReplaceMembers:
			if c.Kind == scimgrouppatch.ReplaceMembers {
				for id := range members {
					m, err := managed(id)
					if err != nil {
						return err
					}
					if m {
						delete(members, id)
					}
				}
			}
			for _, id := range c.MemberIds {
				m, err := managed(id)
				if err != nil {
					return err
				}
				// A member who is already there stays; adding them again is
				// no change.
				if !m && !members[id] {
					return ErrNotManaged
				}
				members[id] = true
			}
		case scimgrouppatch.RemoveMembers:
			for _, id := range c.MemberIds {
				if !members[id] {
					continue
				}
				m, err := managed(id)
				if err != nil {
					return err
				}
				if !m {
					return ErrNotManaged
				}
				delete(members, id)
			}
		case scimgrouppatch.Rename:
			if c.Name == "" {
				return errors.New(ctx, errors.InvalidParameter, op, "a rename needs a name")
			}
			name = c.Name
		default:
			return errors.New(ctx, errors.InvalidParameter, op, "unsupported change")
		}
	}

	ids := make([]string, 0, len(members))
	for id := range members {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	// The version makes this fail if the group changed since it was read.
	var opts []iam.Option
	if name != "" {
		opts = append(opts, iam.WithName(name))
	}
	if _, _, err := groups.SetGroupMembers(ctx, groupId, group.Version, ids, opts...); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}
