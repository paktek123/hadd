// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimstore

import (
	"context"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

// Deactivate stops a user the source manages: in one transaction it marks the
// user deactivated, deletes its auth tokens and cancels its sessions. The
// database refuses new tokens and sessions from then on. Deactivating an
// inactive user succeeds.
func (r *Repository) Deactivate(ctx context.Context, sourceId, userId string) error {
	const op = "scimstore.(Repository).Deactivate"
	return r.manage(ctx, op, sourceId, userId, func(w db.Writer) error {
		return deactivate(ctx, w, userId)
	})
}

// DeleteUser is Deactivate that also removes the user from the groups the
// source manages and then the source's link to the user. The user is kept, and
// stays deactivated. Its other memberships are not changed.
func (r *Repository) DeleteUser(ctx context.Context, sourceId, userId string) error {
	const op = "scimstore.(Repository).DeleteUser"
	// Before the user is locked: a member change locks its group first.
	before := func(w db.Writer) error {
		// Linking a group to the source waits for this transaction, so a new
		// group cannot take the user as a member while it is being deleted.
		if _, err := w.Exec(ctx, `select 1 from scim_source where public_id = ? for update`, []any{sourceId}); err != nil {
			return err
		}
		// Every group of the source gets a new version, not only those that
		// hold the user: a member change that is adding the user right now read
		// an older one, and fails.
		_, err := w.Exec(ctx, `update iam_group set version = version + 1 where public_id in (
select group_id from scim_group_link where source_id = ?)
and exists (select 1 from scim_user_link where source_id = ? and user_id = ?)`, []any{sourceId, sourceId, userId})
		return err
	}
	return r.manage(ctx, op, sourceId, userId, func(w db.Writer) error {
		if err := deactivate(ctx, w, userId); err != nil {
			return err
		}
		// Left in place, the source could neither remove the member nor delete
		// the group.
		for _, q := range []string{
			`delete from iam_group_member_user where group_id in (select group_id from scim_group_link where source_id = ?) and member_id = ?`,
			`delete from scim_user_link where source_id = ? and user_id = ?`,
		} {
			if _, err := w.Exec(ctx, q, []any{sourceId, userId}); err != nil {
				return err
			}
		}
		return nil
	}, before)
}

// Reactivate lets a user the source manages authenticate again.
func (r *Repository) Reactivate(ctx context.Context, sourceId, userId string) error {
	const op = "scimstore.(Repository).Reactivate"
	return r.manage(ctx, op, sourceId, userId, func(w db.Writer) error {
		_, err := w.Exec(ctx, `delete from iam_user_deactivation where user_id = ?`, []any{userId})
		return err
	})
}

// Deactivated reports whether the user is deactivated.
func (r *Repository) Deactivated(ctx context.Context, userId string) (bool, error) {
	const op = "scimstore.(Repository).Deactivated"
	if userId == "" {
		return false, errors.New(ctx, errors.InvalidParameter, op, "missing user id")
	}
	n, err := r.count(ctx, `select count(*) from iam_user_deactivation where user_id = ?`, []any{userId})
	if err != nil {
		return false, errors.Wrap(ctx, err, op)
	}
	return n != 0, nil
}

// manage runs f in a transaction after checking, and locking, that the source
// manages the user. It returns ErrNotFound if it does not. Each before runs
// first in the transaction, ahead of the locks.
func (r *Repository) manage(ctx context.Context, op errors.Op, sourceId, userId string, f func(db.Writer) error, before ...func(db.Writer) error) error {
	if sourceId == "" || userId == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "source and user are required")
	}
	var found bool
	_, err := r.writer.DoTx(ctx, db.StdRetryCnt, db.ExpBackoff{}, func(_ db.Reader, w db.Writer) error {
		found = false
		for _, b := range before {
			if err := b(w); err != nil {
				return err
			}
		}
		// The user is locked before the link, the order a user deletion takes.
		if _, err := w.Exec(ctx, `select 1 from iam_user where public_id = ? for update`, []any{userId}); err != nil {
			return err
		}
		rows, err := w.Query(ctx, `select 1 from scim_user_link where source_id = ? and user_id = ? for update`, []any{sourceId, userId})
		if err != nil {
			return err
		}
		found = rows.Next()
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if !found {
			return nil
		}
		return f(w)
	})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if !found {
		return ErrNotFound
	}
	return nil
}

func deactivate(ctx context.Context, w db.Writer, userId string) error {
	for _, q := range []string{
		`insert into iam_user_deactivation (user_id) values (?) on conflict (user_id) do nothing`,
		// Deleting a token also cancels the sessions started with it.
		`delete from auth_token where auth_account_id in (select public_id from auth_account where iam_user_id = ?)`,
		`insert into session_state (session_id, state)
select s.public_id, 'canceling' from session s
 where s.user_id = ?
   and not exists (select 1 from session_state ss where ss.session_id = s.public_id and ss.state in ('canceling', 'terminated'))`,
	} {
		if _, err := w.Exec(ctx, q, []any{userId}); err != nil {
			return err
		}
	}
	return nil
}
