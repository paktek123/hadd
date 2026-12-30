// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/runbook"
	runbookdb "github.com/paktek123/hadd/internal/runbook/db"
	"github.com/paktek123/hadd/internal/runbook/runaccess"
	"github.com/paktek123/hadd/internal/runbook/runrequest"
	"github.com/paktek123/hadd/internal/runbook/source"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	targetssh "github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type runEvents struct{}

func (runEvents) Emit(context.Context, runbook.Event) error { return nil }

type runAccessEvents struct{}

func (runAccessEvents) Emit(context.Context, runaccess.Event) error { return nil }

type fakeCallers struct{ caller *Caller }

func (f fakeCallers) Caller(context.Context) (Caller, error) { return *f.caller, nil }

// TestRunRPCs checks who may request, see and approve a run, against the real
// run store.
func TestRunRPCs(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	iamRepo := iam.TestRepo(t, conn, wrapper)

	composed := session.TestSessionParams(t, conn, wrapper, iamRepo)
	projectID := composed.ProjectId
	tar := targetssh.TestTarget(ctx, t, conn, projectID, "ssh target")
	composed.TargetId = tar.GetPublicId()
	target.TestTargetAddress(t, conn, tar.GetPublicId(), "127.0.0.1")
	composed.HostSetId, composed.HostId = "", ""
	sess := session.TestSession(t, conn, wrapper, composed).PublicId
	requester := composed.UserId
	approver := iam.TestUser(t, iamRepo, "global").PublicId

	script := []byte("echo \"$RB_SERVICE\"\n")
	sha := strings.Repeat("a", 40)
	fetcher := &source.FakeFetcher{}
	fetcher.Add(sha, "restart.sh", script)
	defs, err := runbookdb.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	def, err := runbook.NewStoredDefinition("rb_1234567890", projectID, runbook.Definition{
		Name: "restart", Interpreter: "sh", Script: script,
		Parameters: []runbook.Parameter{{Name: "SERVICE", Type: runbook.TypeString, Regex: "[a-z]+", Required: true}},
		Selector:   runbook.TargetSelector{TargetIDs: []string{composed.TargetId}},
	}, sha, "restart.sh")
	require.NoError(t, err)
	def.Repository = "ops"
	def, err = defs.Create(ctx, def)
	require.NoError(t, err)

	runs, err := runrequest.New(runrequest.Deps{
		Reader: rw, Writer: rw, Kms: kmsCache, Definitions: defs, Fetcher: fetcher,
		Events: runEvents{}, Access: runAccessEvents{}, Authorizer: NewRunAuthorizer(rw),
	})
	require.NoError(t, err)
	svc, err := NewService(defs, &recEmitter{})
	require.NoError(t, err)
	current := &Caller{}
	g, err := NewGRPCService(svc, fakeCallers{current})
	require.NoError(t, err)

	as := func(user string, grants ...string) {
		var parsed []perms.Grant
		for _, grant := range grants {
			p, err := perms.Parse(ctx, perms.GrantTuple{RoleScopeId: projectID, GrantScopeId: projectID, Grant: grant})
			require.NoError(t, err)
			parsed = append(parsed, p)
		}
		*current = Caller{UserId: user, ACL: perms.NewACL(parsed...)}
	}
	const execute, approve = "ids=*;type=runbook;actions=execute", "ids=*;type=runbook;actions=approve"
	code := func(err error) codes.Code { return status.Code(err) }
	request := &services.RequestRunbookRunRequest{Id: def.Id, SessionId: sess, Parameters: map[string]string{"SERVICE": "canaryvalue"}}

	as(requester, execute)
	_, err = g.RequestRunbookRun(ctx, request)
	assert.Equal(t, codes.Unimplemented, code(err), "without a run store")
	g.WithRuns(runs)

	for name, grants := range map[string][]string{
		"no grant":         nil,
		"approve only":     {approve},
		"wildcard actions": {"ids=*;type=runbook;actions=*"},
		"wildcard type":    {"ids=*;type=*;actions=*"},
	} {
		as(requester, grants...)
		_, err = g.RequestRunbookRun(ctx, request)
		assert.Equal(t, codes.PermissionDenied, code(err), name)
	}
	as(approver, execute)
	_, err = g.RequestRunbookRun(ctx, request)
	assert.Equal(t, codes.PermissionDenied, code(err), "another user's session")

	as(requester, execute, approve)
	_, err = g.RequestRunbookRun(ctx, &services.RequestRunbookRunRequest{Id: def.Id, SessionId: sess, Parameters: request.Parameters, TtlSeconds: 8 * 24 * 3600})
	assert.Equal(t, codes.InvalidArgument, code(err), "too long")
	got, err := g.RequestRunbookRun(ctx, request)
	require.NoError(t, err)
	id := got.RunId
	_, err = g.RequestRunbookRun(ctx, request)
	assert.Equal(t, codes.AlreadyExists, code(err))
	// Nobody approves their own run, whatever their grants.
	_, err = g.ShowRunbookRun(ctx, &services.ShowRunbookRunRequest{Id: id})
	require.NoError(t, err)
	_, err = g.DecideRunbookRun(ctx, &services.DecideRunbookRunRequest{Id: id, Approve: true})
	assert.Equal(t, codes.PermissionDenied, code(err))

	list := func() []*services.RunbookRunSummary {
		out, err := g.ListRunbookRuns(ctx, &services.ListRunbookRunsRequest{ScopeId: projectID})
		require.NoError(t, err)
		return out.Items
	}
	require.Len(t, list(), 1)
	as(approver, execute)
	assert.Empty(t, list(), "execute does not show others' runs")
	_, err = g.ShowRunbookRun(ctx, &services.ShowRunbookRunRequest{Id: id})
	assert.Equal(t, codes.PermissionDenied, code(err))

	as(approver, approve)
	require.Len(t, list(), 1)
	assert.Equal(t, "pending", list()[0].Status)
	_, err = g.DecideRunbookRun(ctx, &services.DecideRunbookRunRequest{Id: id, Approve: true})
	assert.Equal(t, codes.FailedPrecondition, code(err), "not seen yet")
	shown, err := g.ShowRunbookRun(ctx, &services.ShowRunbookRunRequest{Id: id})
	require.NoError(t, err)
	assert.Equal(t, sha, shown.CommitSha)
	require.Len(t, shown.Parameters, 1)
	assert.Equal(t, "canaryvalue", shown.Parameters[0].Value)
	_, err = g.ShowRunbookRun(ctx, &services.ShowRunbookRunRequest{Id: id})
	assert.Equal(t, codes.FailedPrecondition, code(err), "once")
	_, err = g.DecideRunbookRun(ctx, &services.DecideRunbookRunRequest{Id: id, Approve: true})
	require.NoError(t, err)
	assert.Equal(t, "approved", list()[0].Status)
}
