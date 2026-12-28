// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"context"
	"crypto/rand"
	"fmt"
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/accessrequests"
	"github.com/paktek123/hadd/internal/accessrequest"
	talias "github.com/paktek123/hadd/internal/alias/target"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/target/tcp"
	"github.com/paktek123/hadd/internal/types/scope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

// Security decision on #671: a request holds the target id the alias resolved
// to when it was filed. Repointing the alias afterwards changes neither the
// stored grant, nor what an approver sees, nor what is audited.
func TestRepointingAnAliasLeavesAFiledRequestUnchanged(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	require.NoError(t, kmsCache.CreateKeys(ctx, scope.Global.String(), kms.WithRandomReader(rand.Reader)))
	_, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	filed := tcp.TestTarget(ctx, t, conn, proj.GetPublicId(), "filed")
	other := tcp.TestTarget(ctx, t, conn, proj.GetPublicId(), "other")
	aliases, err := talias.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	a, err := talias.NewAlias(ctx, "global", "prod-db", talias.WithDestinationId(filed.GetPublicId()))
	require.NoError(t, err)
	a, err = aliases.CreateAlias(ctx, a)
	require.NoError(t, err)

	// What the CLI does: resolve the alias once, then send only the id.
	resolved, err := aliases.LookupAliasByValue(ctx, "prod-db")
	require.NoError(t, err)
	require.Equal(t, filed.GetPublicId(), resolved.DestinationId)
	grant := "ids=" + resolved.DestinationId + ";actions=authorize-session"

	repo := accessrequest.NewMemRepository()
	audit := &accessrequest.RecordingEmitter{}
	n := 0
	core, err := accessrequest.NewService(accessrequest.ServiceConfig{
		Repo: repo, Policy: accessrequest.DefaultApprovalPolicy(), Audit: audit,
		Clock: fixedClock{}, NewId: func() (string, error) { n++; return fmt.Sprintf("ar_%d", n), nil },
	})
	require.NoError(t, err)
	s, err := NewService(core, repo, actorsByCtx{})
	require.NoError(t, err)

	created, err := s.CreateAccessRequest(as(requester), &pbs.CreateAccessRequestRequest{Item: &pb.AccessRequest{
		ScopeId: proj.GetPublicId(), Grants: []string{grant}, Justification: "why", DurationSeconds: 3600,
	}})
	require.NoError(t, err)
	id := created.Item.Id

	approverOf := func(target string) accessrequest.Actor {
		return accessrequest.Actor{Id: "u_app", CanApprove: true, Grants: []string{"ids=" + target + ";actions=authorize-session"}}
	}
	view := func() *pb.AccessRequest {
		got, err := s.GetAccessRequest(as(approverOf(filed.GetPublicId())), &pbs.GetAccessRequestRequest{Id: id})
		require.NoError(t, err)
		return got.Item
	}
	viewBefore := view()
	storedBefore, err := repo.List(ctx, accessrequest.ListFilter{ScopeId: proj.GetPublicId()})
	require.NoError(t, err)
	eventsBefore := audit.Events()
	require.Len(t, eventsBefore, 1)

	a.DestinationId = other.GetPublicId()
	_, updated, err := aliases.UpdateAlias(ctx, a, a.Version, []string{"DestinationId"})
	require.NoError(t, err)
	require.Equal(t, 1, updated)
	resolved, err = aliases.LookupAliasByValue(ctx, "prod-db")
	require.NoError(t, err)
	require.Equal(t, other.GetPublicId(), resolved.DestinationId, "the alias now points elsewhere")

	assert.True(t, proto.Equal(viewBefore, view()), "approver view changed")
	assert.Equal(t, []string{grant}, view().Grants)
	storedAfter, err := repo.List(ctx, accessrequest.ListFilter{ScopeId: proj.GetPublicId()})
	require.NoError(t, err)
	assert.Equal(t, storedBefore, storedAfter)
	assert.Equal(t, eventsBefore, audit.Events())

	// Authority over the alias's new target does not approve the request, and
	// the approval is recorded for the target that was filed.
	_, err = s.ApproveAccessRequest(as(approverOf(other.GetPublicId())), &pbs.ApproveAccessRequestRequest{Id: id, Version: viewBefore.Version})
	assert.Equal(t, codes.PermissionDenied, code(err))
	_, err = s.ApproveAccessRequest(as(approverOf(filed.GetPublicId())), &pbs.ApproveAccessRequestRequest{Id: id, Version: viewBefore.Version})
	require.NoError(t, err)
	events := audit.Events()
	require.Len(t, events, 2)
	assert.Equal(t, []string{grant}, events[1].Grants)
}
