// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/scopes"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/policyhook"
	"github.com/paktek123/hadd/internal/target/targettest"
	"github.com/paktek123/hadd/internal/target/targettest/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeAuthorizer struct {
	d      policyhook.Decision
	called int
	gotReq string
	gotG   bool
	gotIn  policyhook.Input
}

func (f *fakeAuthorizer) Authorize(_ context.Context, requestID string, grantsAllowed bool, in policyhook.Input) (policyhook.Decision, policyhook.Reason) {
	f.called++
	f.gotReq, f.gotG, f.gotIn = requestID, grantsAllowed, in
	return f.d, policyhook.ReasonDeny
}

func TestExternalAuthorize(t *testing.T) {
	ctx := context.Background()
	tgt := &targettest.Target{Target: &store.Target{PublicId: "ttcp_1234567890", ProjectId: "p_1234567890"}}
	scope := &scopes.ScopeInfo{Id: "p_1234567890"}

	noIP := ctx
	ctx, err := event.NewRequestInfoContext(ctx, &event.RequestInfo{Id: "i", EventId: "e", ClientIp: "203.0.113.1"})
	require.NoError(t, err)

	t.Run("no client address is forbidden without asking", func(t *testing.T) {
		f := &fakeAuthorizer{d: policyhook.Allow}
		require.Error(t, Service{}.WithSessionAuthorizer(f).externalAuthorize(noIP, "req", "u_1", nil, scope, tgt, ""))
		assert.Zero(t, f.called)
	})
	t.Run("no authorizer configured is a no-op", func(t *testing.T) {
		require.NoError(t, Service{}.externalAuthorize(ctx, "req", "u_1", nil, scope, tgt, "hst_1"))
		require.NoError(t, Service{}.WithSessionAuthorizer(nil).externalAuthorize(ctx, "req", "u_1", nil, scope, tgt, "hst_1"))
	})
	t.Run("allow continues and input is minimal", func(t *testing.T) {
		f := &fakeAuthorizer{d: policyhook.Allow}
		require.NoError(t, Service{}.WithSessionAuthorizer(f).externalAuthorize(ctx, "req", "u_1", nil, scope, tgt, "hst_1"))
		assert.Equal(t, 1, f.called)
		assert.Equal(t, "req", f.gotReq)
		assert.True(t, f.gotG, "authorizer is only consulted after grants allowed")
		assert.Equal(t, "u_1", f.gotIn.PrincipalID)
		assert.Equal(t, "ttcp_1234567890", f.gotIn.TargetID)
		assert.Equal(t, "hst_1", f.gotIn.HostID)
		assert.Equal(t, "authorize-session", f.gotIn.Action)
		assert.Equal(t, []string{"p_1234567890"}, f.gotIn.ScopeIDs)
	})
	t.Run("source ip, account and organization are sent", func(t *testing.T) {
		f := &fakeAuthorizer{d: policyhook.Allow}
		rctx, err := event.NewRequestInfoContext(ctx, &event.RequestInfo{Id: "i", EventId: "e", ClientIp: "203.0.113.7"})
		require.NoError(t, err)
		acct := "acct_1234567890"
		orgScope := &scopes.ScopeInfo{Id: "p_1234567890", ParentScopeId: "o_1234567890"}
		require.NoError(t, Service{}.WithSessionAuthorizer(f).externalAuthorize(rctx, "req", "u_1", &acct, orgScope, tgt, ""))
		assert.Equal(t, "203.0.113.7", f.gotIn.SourceIP)
		assert.Equal(t, acct, f.gotIn.AccountID)
		assert.Equal(t, []string{"p_1234567890", "o_1234567890"}, f.gotIn.ScopeIDs)
	})
	t.Run("deny is a generic forbidden error", func(t *testing.T) {
		f := &fakeAuthorizer{d: policyhook.Deny}
		err := Service{}.WithSessionAuthorizer(f).externalAuthorize(ctx, "req", "u_1", nil, scope, tgt, "")
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "deny")
	})
	t.Run("zero decision is deny", func(t *testing.T) {
		f := &fakeAuthorizer{}
		require.Error(t, Service{}.WithSessionAuthorizer(f).externalAuthorize(ctx, "req", "u_1", nil, scope, tgt, ""))
	})
	t.Run("typed nil hook fails closed", func(t *testing.T) {
		var h *policyhook.Hook
		require.Error(t, Service{}.WithSessionAuthorizer(h).externalAuthorize(ctx, "req", "u_1", nil, scope, tgt, ""))
	})
}
