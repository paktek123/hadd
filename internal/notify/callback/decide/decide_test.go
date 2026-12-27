// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package decide

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/stretchr/testify/require"
)

var _ Service = (*accessrequest.Service)(nil)

type fakeService struct {
	calls []string
	err   error
}

func (f *fakeService) Approve(_ context.Context, a accessrequest.Actor, id string) (accessrequest.Request, error) {
	f.calls = append(f.calls, "approve "+a.Id+" "+id)
	return accessrequest.Request{}, f.err
}

func (f *fakeService) Deny(_ context.Context, a accessrequest.Actor, id string) (accessrequest.Request, error) {
	f.calls = append(f.calls, "deny "+a.Id+" "+id)
	return accessrequest.Request{}, f.err
}

func setup() (*Decider, *fakeService, *[]Record) {
	svc := &fakeService{}
	var recs []Record
	return &Decider{
		Service: svc,
		Actor: func(_ context.Context, userID, _ string) (accessrequest.Actor, error) {
			return accessrequest.Actor{Id: userID, CanApprove: true}, nil
		},
		Allowed: func(context.Context, string, string, action.Type) bool { return true },
		Audit:   func(_ context.Context, r Record) error { recs = append(recs, r); return nil },
	}, svc, &recs
}

var call = Call{Callback: "ops", Provider: "slack", UserID: "u_1", RequestID: "ar_1", Approve: true}

func TestApply(t *testing.T) {
	d, svc, recs := setup()
	require.NoError(t, d.Apply(context.Background(), call))
	denied := call
	denied.Approve = false
	require.NoError(t, d.Apply(context.Background(), denied))
	require.Equal(t, []string{"approve u_1 ar_1", "deny u_1 ar_1"}, svc.calls)
	require.Equal(t, []Record{
		{"ops", "slack", "u_1", "ar_1", "approve", "attempted", ""},
		{"ops", "slack", "u_1", "ar_1", "deny", "attempted", ""},
	}, *recs)
}

func TestApplyRefuses(t *testing.T) {
	ctx := context.Background()

	d, svc, recs := setup()
	svc.err = errors.New("canary: self approval")
	err := d.Apply(ctx, call)
	require.ErrorIs(t, err, ErrRefused)
	require.NotContains(t, err.Error(), "canary")
	require.Equal(t, "refused", (*recs)[1].Outcome)
	require.Equal(t, ReasonService, (*recs)[1].Reason)

	for name, actor := range map[string]func(context.Context, string, string) (accessrequest.Actor, error){
		"unknown user": func(context.Context, string, string) (accessrequest.Actor, error) {
			return accessrequest.Actor{}, errors.New("gone")
		},
		"another user": func(context.Context, string, string) (accessrequest.Actor, error) {
			return accessrequest.Actor{Id: "u_2", CanApprove: true}, nil
		},
	} {
		d, svc, recs := setup()
		d.Actor = actor
		require.ErrorIs(t, d.Apply(ctx, call), ErrRefused, name)
		require.Empty(t, svc.calls, name)
		require.Equal(t, "refused", (*recs)[0].Outcome, name)
	}

	d, svc, _ = setup()
	d.Audit = func(context.Context, Record) error { return errors.New("sink down") }
	require.ErrorIs(t, d.Apply(ctx, call), ErrAudit)
	require.Empty(t, svc.calls)

	d, svc, _ = setup()
	for _, bad := range []Call{
		{},
		{Callback: "ops", Provider: "slack", RequestID: "ar_1"},
		{Callback: "ops", Provider: "slack", UserID: "u_1"},
	} {
		require.ErrorIs(t, d.Apply(ctx, bad), ErrInvalid)
	}
	require.Empty(t, svc.calls)
	require.ErrorIs(t, (&Decider{}).Apply(ctx, call), ErrConfig)
}

// The service checks only CanApprove, which comes from the approve grant. A
// user with approve and no deny grant must not deny from chat.
func TestApplyRequiresTheGrantForTheAction(t *testing.T) {
	for _, approve := range []bool{true, false} {
		granted := action.Approve
		if !approve {
			granted = action.Deny
		}
		for _, held := range []action.Type{action.Approve, action.Deny} {
			d, svc, recs := setup()
			d.Allowed = func(_ context.Context, userID, requestID string, act action.Type) bool {
				require.Equal(t, "u_1", userID)
				require.Equal(t, "ar_1", requestID)
				return act == held
			}
			c := call
			c.Approve = approve
			err := d.Apply(context.Background(), c)
			if held == granted {
				require.NoError(t, err)
				require.Len(t, svc.calls, 1)
				continue
			}
			require.ErrorIs(t, err, ErrRefused)
			require.Empty(t, svc.calls)
			require.Len(t, *recs, 1)
			require.Equal(t, ReasonNotPermitted, (*recs)[0].Reason)
		}
	}
}
