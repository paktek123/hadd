// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/runbooks"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type noEmit struct{}

func (noEmit) Emit(context.Context, runbooks.WriteEvent) error { return nil }

type noCaller struct{}

func (noCaller) Caller(context.Context) (runbooks.Caller, error) {
	return runbooks.Caller{}, errors.New("unauthenticated")
}

func TestNewRunbookServer_FailClosed(t *testing.T) {
	// Every missing dependency leaves the API unregistered (nil server).
	assert.Nil(t, newRunbookServer(nil, noEmit{}, noCaller{}))
	assert.Nil(t, newRunbookServer(nil, nil, nil))
}

func TestRunbookAuditEmitter(t *testing.T) {
	ctx := context.Background()
	require.Error(t, runbookAuditEmitter{}.Emit(ctx, runbooks.WriteEvent{}))

	var got string
	e := runbookAuditEmitter{write: func(_ context.Context, _ event.Op, operation string) error { got = operation; return nil }}
	require.NoError(t, e.Emit(ctx, runbooks.WriteEvent{
		Op: "delete", RunbookId: "rb_1", ScopeId: "global", PrincipalId: "u_1", Version: 3,
		Timestamp: time.Unix(0, 0), CommitSHA: "0123abc", ParamNames: []string{"host", "lines"},
	}))
	assert.Equal(t, "runbook.delete runbook_id=rb_1 scope_id=global principal_id=u_1 version=3 "+
		"at=1970-01-01T00:00:00Z commit_sha=0123abc param_names=[host lines]", got)

	require.NoError(t, e.Emit(ctx, runbooks.WriteEvent{Op: "create", RunbookId: "rb_1", Timestamp: time.Unix(0, 0)}))
	assert.NotContains(t, got, "commit_sha")
	assert.NotContains(t, got, "param_names")

	failing := runbookAuditEmitter{write: func(context.Context, event.Op, string) error { return errors.New("canary") }}
	err := failing.Emit(ctx, runbooks.WriteEvent{Op: "create", Timestamp: time.Unix(0, 0)})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "canary")
}

type userNoGrants struct{}

func (userNoGrants) Caller(context.Context) (runbooks.Caller, error) {
	return runbooks.Caller{UserId: "u_1234567890"}, nil
}

func TestNewRunbookServer_ServedRPCsRefuseWithoutAuthOrGrant(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		callers runbooks.CallerResolver
		want    codes.Code
	}{
		"unauthenticated": {noCaller{}, codes.Unauthenticated},
		"no grants":       {userNoGrants{}, codes.PermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			srv := newRunbookServer(runbook.NewMemRepository(), noEmit{}, tc.callers)
			require.NotNil(t, srv)

			_, err := srv.GetRunbook(ctx, &pbs.GetRunbookRequest{Id: "rb_1234567890"})
			assert.Equal(t, tc.want, status.Code(err))
			_, err = srv.ListRunbooks(ctx, &pbs.ListRunbooksRequest{ScopeId: "global"})
			assert.Equal(t, tc.want, status.Code(err))
			_, err = srv.DeleteRunbook(ctx, &pbs.DeleteRunbookRequest{Id: "rb_1234567890"})
			assert.Equal(t, tc.want, status.Code(err))
		})
	}
}

func TestToAPIStatusErr(t *testing.T) {
	assert.NoError(t, toAPIStatusErr(nil))
	for name, tc := range map[string]struct {
		in     error
		code   codes.Code
		status int32
	}{
		"unauthenticated":   {status.Error(codes.Unauthenticated, "unauthenticated"), codes.Unauthenticated, 401},
		"permission denied": {status.Error(codes.PermissionDenied, "forbidden"), codes.PermissionDenied, 403},
		"invalid argument":  {status.Error(codes.InvalidArgument, "invalid request"), codes.InvalidArgument, 400},
		"aborted":           {status.Error(codes.Aborted, "conflict"), codes.Aborted, 409},
		"plain error":       {errors.New("boom canary"), codes.Internal, 500},
	} {
		t.Run(name, func(t *testing.T) {
			err := toAPIStatusErr(tc.in)
			require.Error(t, err)
			// gRPC clients keep the original code.
			assert.Equal(t, tc.code, status.Code(err))
			// The controller interceptor and gateway see an ApiError with the
			// matching HTTP status.
			var api *handlers.ApiError
			require.True(t, errors.As(err, &api))
			assert.Equal(t, tc.status, api.Status)
			// A non-status error's text is never forwarded.
			assert.NotContains(t, err.Error(), "canary")
		})
	}
}
