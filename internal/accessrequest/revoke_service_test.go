// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Revoke removes the access, is audited before it is committed and leaves the
// request approved when the audit record cannot be written.
func TestServiceRevoke(t *testing.T) {
	ctx := context.Background()
	const grant = "ids=ttcp_1234567890;actions=authorize-session"
	repo := NewMemRepository()
	audit := &RecordingEmitter{}
	notes := &revokeNotes{}
	svc, err := NewService(ServiceConfig{
		Repo: repo, Policy: DefaultApprovalPolicy(), Audit: audit, Clock: SystemClock{}, Notifier: notes,
		NewId: func() (string, error) { return "ar_1", nil },
	})
	require.NoError(t, err)
	req := Actor{Id: "u_req"}
	app := Actor{Id: "u_app", CanApprove: true, Grants: []string{grant}}

	_, err = svc.Create(ctx, req, "p_1", []string{grant}, "why", time.Hour)
	require.NoError(t, err)
	_, err = svc.Approve(ctx, app, "ar_1")
	require.NoError(t, err)

	_, err = svc.Revoke(ctx, Actor{Id: "u_other"}, "ar_1")
	assert.ErrorIs(t, err, ErrApproverNotAuthorized)

	audit.Err = errors.New("down")
	_, err = svc.Revoke(ctx, app, "ar_1")
	require.Error(t, err)
	cur, err := repo.Get(ctx, "ar_1")
	require.NoError(t, err)
	assert.Equal(t, StateApproved, cur.State)
	assert.NotContains(t, notes.kinds, NotifyRevoked, "a refused revoke sends nothing")

	audit.Err = nil
	out, err := svc.Revoke(ctx, req, "ar_1") // the requester gives up access
	require.NoError(t, err)
	assert.Equal(t, StateRevoked, out.State)
	assert.False(t, out.Active(time.Now()))
	granted, _ := EffectiveGrants(ctx, []Request{out}, time.Now())
	assert.Empty(t, granted)
	evs := audit.Events()
	last := evs[len(evs)-1]
	assert.Equal(t, EventRevoke, last.Type)
	assert.Equal(t, "u_req", last.ApproverId)
	assert.Equal(t, []NotifyKind{NotifyRequested, NotifyApproved, NotifyRevoked}, notes.kinds)
}

type revokeNotes struct{ kinds []NotifyKind }

func (n *revokeNotes) Notify(_ context.Context, kind NotifyKind, _ Request) error {
	n.kinds = append(n.kinds, kind)
	return nil
}
