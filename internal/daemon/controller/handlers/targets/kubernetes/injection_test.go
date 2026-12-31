// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes_test

import (
	"context"
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	uuid "github.com/hashicorp/go-uuid"
	"github.com/mr-tron/base58"
	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/credential"
	credstatic "github.com/paktek123/hadd/internal/credential/static"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	authpb "github.com/paktek123/hadd/internal/gen/controller/auth"
	serverpb "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/requests"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target/kubernetes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// TestKubernetesTargetService_Injection adds an injected credential to a
// kubernetes target and authorizes sessions of it.
func TestKubernetesTargetService_Injection(t *testing.T) {
	ctx := context.Background()
	server.TestUseCommunityFilterWorkersFn(t)
	conn, _ := db.TestSetup(t, "postgres")
	wrapper := db.TestWrapper(t)
	testKms := kms.TestKms(t, conn, wrapper)
	rw := db.New(conn)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	iamRepoFn := func() (*iam.Repository, error) { return iamRepo, nil }
	tokenRepoFn := func() (*authtoken.Repository, error) { return authtoken.NewRepository(ctx, rw, rw, testKms) }
	serversRepoFn := func() (*server.Repository, error) { return server.NewRepository(ctx, rw, rw, testKms) }
	org, proj := iam.TestScopes(t, iamRepo)
	at := authtoken.TestAuthToken(t, conn, testKms, org.GetPublicId())
	r := iam.TestRole(t, conn, proj.GetPublicId())
	_ = iam.TestUserRole(t, conn, r.GetPublicId(), at.GetIamUserId())
	_ = iam.TestRoleGrant(t, conn, r.GetPublicId(), "ids=*;type=*;actions=*")
	server.TestKmsWorker(t, conn, wrapper)

	s, err := kubeTestService(t, ctx, conn, testKms, wrapper)
	require.NoError(t, err)
	requestContext := context.WithValue(ctx, requests.ContextRequestInformationKey, &requests.RequestContext{})
	authCtx := auth.NewVerifierContext(requestContext, iamRepoFn, tokenRepoFn, serversRepoFn, testKms, &authpb.RequestInfo{
		TokenFormat: uint32(auth.AuthTokenTypeBearer),
		PublicId:    at.GetPublicId(),
		Token:       at.GetToken(),
	})

	created, err := s.CreateTarget(authCtx, &pbs.CreateTargetRequest{Item: &pb.Target{
		ScopeId: proj.GetPublicId(),
		Name:    wrapperspb.String("cluster"),
		Type:    kubernetes.Subtype.String(),
		Address: wrapperspb.String("api.internal.example.com"),
		Attrs: &pb.Target_KubernetesTargetAttributes{KubernetesTargetAttributes: &pb.KubernetesTargetAttributes{
			CaCertificate: wrapperspb.String(testCAPEM(t)),
			TlsServerName: wrapperspb.String("api.example.com"),
		}},
	}})
	require.NoError(t, err)
	id := created.GetItem().GetId()
	version := func() uint32 {
		got, err := s.GetTarget(authCtx, &pbs.GetTargetRequest{Id: id})
		require.NoError(t, err)
		return got.GetItem().GetVersion()
	}

	store := credstatic.TestCredentialStore(t, conn, wrapper, proj.GetPublicId())
	jsonCredential := func(object map[string]any) string {
		secret, err := structpb.NewStruct(object)
		require.NoError(t, err)
		return credstatic.TestJsonCredential(t, conn, wrapper, store.GetPublicId(), proj.GetPublicId(), credential.JsonObject{Struct: secret}).GetPublicId()
	}
	brokered := jsonCredential(map[string]any{"token": "canary-brokered"})
	injected := jsonCredential(map[string]any{"token": "canary-injected"})
	second := jsonCredential(map[string]any{"token": "canary-second"})
	password := credstatic.TestUsernamePasswordCredential(t, conn, wrapper, "user", "canary-password", store.GetPublicId(), proj.GetPublicId()).GetPublicId()

	set := func(broker, inject []string) error {
		_, err := s.SetTargetCredentialSources(authCtx, &pbs.SetTargetCredentialSourcesRequest{
			Id: id, Version: version(), BrokeredCredentialSourceIds: broker, InjectedApplicationCredentialSourceIds: inject,
		})
		return err
	}
	add := func(broker, inject []string) error {
		_, err := s.AddTargetCredentialSources(authCtx, &pbs.AddTargetCredentialSourcesRequest{
			Id: id, Version: version(), BrokeredCredentialSourceIds: broker, InjectedApplicationCredentialSourceIds: inject,
		})
		return err
	}
	invalid := handlers.ApiErrorWithCode(codes.InvalidArgument)

	assert.ErrorIs(t, set([]string{brokered}, []string{injected}), invalid)
	assert.ErrorIs(t, set(nil, []string{injected, second}), invalid)
	assert.ErrorIs(t, set(nil, []string{password}), invalid)

	sessionRepo, err := session.NewRepository(ctx, rw, rw, testKms)
	require.NoError(t, err)
	authorize := func() (*session.Session, *pb.SessionAuthorizationData, []*pb.SessionCredential) {
		corId, err := uuid.GenerateUUID()
		require.NoError(t, err)
		actx, err := event.NewCorrelationIdContext(authCtx, corId)
		require.NoError(t, err)
		resp, err := s.AuthorizeSession(actx, &pbs.AuthorizeSessionRequest{Id: id})
		require.NoError(t, err)
		sess, _, err := sessionRepo.LookupSession(ctx, resp.GetItem().GetSessionId())
		require.NoError(t, err)
		return sess, decodeAuthzData(t, resp.GetItem().GetAuthorizationToken()), resp.GetItem().GetCredentials()
	}

	require.NoError(t, add([]string{brokered}, nil))
	assert.ErrorIs(t, add(nil, []string{injected}), invalid)
	relayed, sad, creds := authorize()
	assert.False(t, relayed.KubernetesInjects)
	assert.False(t, sad.GetKubernetesWorkerTls())
	assert.Len(t, creds, 1)

	require.NoError(t, set(nil, []string{injected}))
	assert.ErrorIs(t, add([]string{brokered}, nil), invalid)
	assert.ErrorIs(t, add(nil, []string{second}), invalid)
	sess, sad, creds := authorize()
	assert.True(t, sess.KubernetesInjects)
	assert.True(t, sad.GetKubernetesWorkerTls())
	assert.Empty(t, creds, "an injected credential is not handed to the user")
	stored, err := sessionRepo.ListSessionCredentials(ctx, proj.GetPublicId(), sess.PublicId)
	require.NoError(t, err)
	require.Len(t, stored, 1)
	got := &serverpb.Credential{}
	require.NoError(t, proto.Unmarshal(stored[0], got))
	assert.Equal(t, "canary-injected", got.GetBearerToken().GetToken())

	// Changing the target does not turn an authorized session into a relay.
	require.NoError(t, set(nil, nil))
	after, _, err := sessionRepo.LookupSession(ctx, sess.PublicId)
	require.NoError(t, err)
	assert.True(t, after.KubernetesInjects)
}

func decodeAuthzData(t *testing.T, token string) *pb.SessionAuthorizationData {
	t.Helper()
	raw, err := base58.FastBase58Decoding(token)
	require.NoError(t, err)
	out := &pb.SessionAuthorizationData{}
	require.NoError(t, proto.Unmarshal(raw, out))
	return out
}
