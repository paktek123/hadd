// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimstore

import (
	"context"
	"strings"

	"github.com/paktek123/hadd/internal/errors"
)

// UpdateUserLink replaces the userName and externalId of a user the source
// manages. The user and account of a link never change.
func (r *Repository) UpdateUserLink(ctx context.Context, sourceId, userId, userName, externalId string) error {
	const op = "scimstore.(Repository).UpdateUserLink"
	if sourceId == "" || userId == "" || strings.TrimSpace(userName) == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "source, user and userName are required")
	}
	n, err := r.exec(ctx, op, `update scim_user_link set user_name = ?, external_id = nullif(?, '') where source_id = ? and user_id = ?`,
		userName, externalId, sourceId, userId)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// UpdateGroupLink replaces the externalId of a group the source manages.
func (r *Repository) UpdateGroupLink(ctx context.Context, sourceId, groupId, externalId string) error {
	const op = "scimstore.(Repository).UpdateGroupLink"
	if sourceId == "" || groupId == "" || externalId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "source, group and externalId are required")
	}
	n, err := r.exec(ctx, op, `update scim_group_link set external_id = ? where source_id = ? and group_id = ?`,
		externalId, sourceId, groupId)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}

// UnlinkGroup stops the source from managing a group. The group, its members
// and its grants are not changed.
func (r *Repository) UnlinkGroup(ctx context.Context, sourceId, groupId string) error {
	const op = "scimstore.(Repository).UnlinkGroup"
	if sourceId == "" || groupId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "source and group are required")
	}
	n, err := r.exec(ctx, op, `delete from scim_group_link where source_id = ? and group_id = ?`, sourceId, groupId)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotFound
	}
	return nil
}
