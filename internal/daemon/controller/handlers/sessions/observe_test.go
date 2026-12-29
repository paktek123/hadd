// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessions_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/sessions"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	authpb "github.com/paktek123/hadd/internal/gen/controller/auth"
	"github.com/paktek123/hadd/internal/host/static"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/requests"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/tcp"
)

// Observing needs the observe action, which "*" includes. A service that was not
// given a way to issue tokens refuses.
func TestObserveSession(t *testing.T) {
	conn, _ := db.TestSetup(t, "postgres")
	wrap := db.TestWrapper(t)
	kms := kms.TestKms(t, conn, wrap)
	iamRepo := iam.TestRepo(t, conn, wrap)
	rw := db.New(conn)
	ctx := context.Background()
	iamRepoFn := func() (*iam.Repository, error) { return iamRepo, nil }
	sessRepoFn := func(opt ...session.Option) (*session.Repository, error) {
		return session.NewRepository(ctx, rw, rw, kms, opt...)
	}
	tokenRepoFn := func() (*authtoken.Repository, error) { return authtoken.NewRepository(ctx, rw, rw, kms) }
	serversRepoFn := func() (*server.Repository, error) { return server.NewRepository(ctx, rw, rw, kms) }

	o, p := iam.TestScopes(t, iamRepo)
	owner := authtoken.TestAuthToken(t, conn, kms, o.GetPublicId())
	hc := static.TestCatalogs(t, conn, p.GetPublicId(), 1)[0]
	hs := static.TestSets(t, conn, hc.GetPublicId(), 1)[0]
	h := static.TestHosts(t, conn, hc.GetPublicId(), 1)[0]
	static.TestSetMembers(t, conn, hs.GetPublicId(), []*static.Host{h})
	tar := tcp.TestTarget(ctx, t, conn, p.GetPublicId(), "test", target.WithHostSources([]string{hs.GetPublicId()}))
	sess := session.TestSession(t, conn, wrap, session.ComposedOf{
		UserId:      owner.GetIamUserId(),
		HostId:      h.GetPublicId(),
		TargetId:    tar.GetPublicId(),
		HostSetId:   hs.GetPublicId(),
		AuthTokenId: owner.GetPublicId(),
		ProjectId:   p.GetPublicId(),
		Endpoint:    "tcp://127.0.0.1:22",
	})

	s, err := sessions.NewService(ctx, sessRepoFn, iamRepoFn, 1000)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		grant string
		id    string
		want  codes.Code
	}{
		"no grant":    {"", sess.GetPublicId(), codes.PermissionDenied},
		"read is not": {"ids=*;type=session;actions=read", sess.GetPublicId(), codes.PermissionDenied},
		"observe":     {"ids=*;type=session;actions=observe", sess.GetPublicId(), codes.Unimplemented},
		"all actions": {"ids=*;type=session;actions=*", sess.GetPublicId(), codes.Unimplemented},
		"no session":  {"ids=*;type=session;actions=observe", globals.SessionPrefix + "_DoesntExis", codes.NotFound},
		"wrong id":    {"ids=*;type=session;actions=observe", "j_1234567890", codes.InvalidArgument},
	} {
		t.Run(name, func(t *testing.T) {
			at := authtoken.TestAuthToken(t, conn, kms, o.GetPublicId())
			if tc.grant != "" {
				role := iam.TestRole(t, conn, p.GetPublicId())
				iam.TestRoleGrant(t, conn, role.GetPublicId(), tc.grant)
				iam.TestUserRole(t, conn, role.GetPublicId(), at.GetIamUserId())
			}
			reqCtx := context.WithValue(ctx, requests.ContextRequestInformationKey, &requests.RequestContext{})
			vctx := auth.NewVerifierContext(reqCtx, iamRepoFn, tokenRepoFn, serversRepoFn, kms, &authpb.RequestInfo{
				TokenFormat: uint32(auth.AuthTokenTypeBearer),
				PublicId:    at.GetPublicId(),
				Token:       at.GetToken(),
			})
			got, err := s.ObserveSession(vctx, &pbs.ObserveSessionRequest{Id: tc.id})
			assert.Nil(t, got)
			assert.ErrorIs(t, err, handlers.ApiErrorWithCode(tc.want))
		})
	}
}
