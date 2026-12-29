// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package http_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/hashicorp/go-uuid"
	"github.com/paktek123/hadd/globals"
	talias "github.com/paktek123/hadd/internal/alias/target"
	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/credential"
	credstatic "github.com/paktek123/hadd/internal/credential/static"
	"github.com/paktek123/hadd/internal/credential/vault"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	targetservice "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets"
	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/http"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	authpb "github.com/paktek123/hadd/internal/gen/controller/auth"
	serverpb "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	hostplugin "github.com/paktek123/hadd/internal/host/plugin"
	hoststatic "github.com/paktek123/hadd/internal/host/static"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/requests"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	targethttp "github.com/paktek123/hadd/internal/target/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/protobuf/field_mask"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// httpTestService builds the target service, so that http targets go through the real registered handler.
func httpTestService(t *testing.T, ctx context.Context, conn *db.DB, kms *kms.Kms, wrapper wrapping.Wrapper) (targetservice.Service, error) {
	t.Helper()
	rw := db.New(conn)
	sche := scheduler.TestScheduler(t, conn, wrapper)
	workerRPCGracePeriod := new(atomic.Int64)
	workerRPCGracePeriod.Store(int64(server.DefaultLiveness))
	repoFn := func(o ...target.Option) (*target.Repository, error) {
		return target.NewRepository(ctx, rw, rw, kms, o...)
	}
	iamRepoFn := func() (*iam.Repository, error) {
		return iam.TestRepo(t, conn, wrapper), nil
	}
	serversRepoFn := func() (*server.Repository, error) {
		return server.NewRepository(ctx, rw, rw, kms)
	}
	sessionRepoFn := func(opts ...session.Option) (*session.Repository, error) {
		return session.NewRepository(ctx, rw, rw, kms, opts...)
	}
	staticHostRepoFn := func() (*hoststatic.Repository, error) {
		return hoststatic.NewRepository(ctx, rw, rw, kms)
	}
	pluginHostRepoFn := func() (*hostplugin.Repository, error) {
		return hostplugin.NewRepository(ctx, rw, rw, kms, sche, map[string]plgpb.HostPluginServiceClient{})
	}
	vaultCredRepoFn := func() (*vault.Repository, error) {
		return vault.NewRepository(ctx, rw, rw, kms, sche)
	}
	staticCredRepoFn := func() (*credstatic.Repository, error) {
		return credstatic.NewRepository(context.Background(), rw, rw, kms)
	}
	targetAliasRepoFn := func() (*talias.Repository, error) {
		return talias.NewRepository(ctx, rw, rw, kms)
	}
	return targetservice.NewService(ctx, kms, repoFn, iamRepoFn, serversRepoFn, sessionRepoFn, pluginHostRepoFn, staticHostRepoFn, vaultCredRepoFn, staticCredRepoFn, targetAliasRepoFn, nil, workerRPCGracePeriod, 1000, nil)
}

// TestHttpTargetService creates, reads and updates an http target through the
// target service, and checks that an authorized session keeps the settings the
// target had.
func TestHttpTargetService(t *testing.T) {
	ctx := context.Background()
	server.TestUseCommunityFilterWorkersFn(t)
	conn, _ := db.TestSetup(t, "postgres")
	wrapper := db.TestWrapper(t)
	testKms := kms.TestKms(t, conn, wrapper)
	rw := db.New(conn)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	iamRepoFn := func() (*iam.Repository, error) { return iamRepo, nil }
	tokenRepoFn := func() (*authtoken.Repository, error) {
		return authtoken.NewRepository(ctx, rw, rw, testKms)
	}
	serversRepoFn := func() (*server.Repository, error) {
		return server.NewRepository(ctx, rw, rw, testKms)
	}
	org, proj := iam.TestScopes(t, iamRepo)
	at := authtoken.TestAuthToken(t, conn, testKms, org.GetPublicId())
	r := iam.TestRole(t, conn, proj.GetPublicId())
	_ = iam.TestUserRole(t, conn, r.GetPublicId(), at.GetIamUserId())
	_ = iam.TestRoleGrant(t, conn, r.GetPublicId(), "ids=*;type=*;actions=*")
	server.TestKmsWorker(t, conn, wrapper)

	s, err := httpTestService(t, ctx, conn, testKms, wrapper)
	require.NoError(t, err)
	requestContext := context.WithValue(ctx, requests.ContextRequestInformationKey, &requests.RequestContext{})
	authCtx := auth.NewVerifierContext(requestContext, iamRepoFn, tokenRepoFn, serversRepoFn, testKms, &authpb.RequestInfo{
		TokenFormat: uint32(auth.AuthTokenTypeBearer),
		PublicId:    at.GetPublicId(),
		Token:       at.GetToken(),
	})

	newTarget := func(name string, attrs *targets.HttpTargetAttributes) *targets.Target {
		return &targets.Target{
			ScopeId: proj.GetPublicId(),
			Name:    wrapperspb.String(name),
			Type:    targethttp.Subtype.String(),
			Address: wrapperspb.String("app.internal.example.com"),
			Attrs:   &targets.Target_HttpTargetAttributes{HttpTargetAttributes: attrs},
		}
	}

	// Defaults follow the scheme.
	plain, err := s.CreateTarget(authCtx, &pbs.CreateTargetRequest{Item: newTarget("plain", &targets.HttpTargetAttributes{
		Scheme: wrapperspb.String("http"),
	})})
	require.NoError(t, err)
	assert.Equal(t, uint32(80), plain.GetItem().GetHttpTargetAttributes().GetDefaultPort().GetValue())

	ca := testCAPEM(t)
	created, err := s.CreateTarget(authCtx, &pbs.CreateTargetRequest{Item: newTarget("secure", &targets.HttpTargetAttributes{
		CaCertificate: wrapperspb.String(ca),
		TlsServerName: wrapperspb.String("app.example.com"),
	})})
	require.NoError(t, err)
	id := created.GetItem().GetId()
	require.True(t, strings.HasPrefix(id, globals.HttpTargetPrefix+"_"), id)

	read := func() *targets.Target {
		got, err := s.GetTarget(authCtx, &pbs.GetTargetRequest{Id: id})
		require.NoError(t, err)
		return got.GetItem()
	}
	attrs := read().GetHttpTargetAttributes()
	assert.Equal(t, uint32(443), attrs.GetDefaultPort().GetValue())
	assert.Equal(t, "https", attrs.GetScheme().GetValue())
	assert.Equal(t, ca, attrs.GetCaCertificate().GetValue())
	assert.Equal(t, "app.example.com", attrs.GetTlsServerName().GetValue())

	for name, bad := range map[string]*targets.HttpTargetAttributes{
		"unknown scheme": {Scheme: wrapperspb.String("ftp")},
		"CA over http":   {Scheme: wrapperspb.String("http"), CaCertificate: wrapperspb.String(ca)},
		"private key":    {CaCertificate: wrapperspb.String("-----BEGIN PRIVATE KEY-----\nCANARY\n-----END PRIVATE KEY-----\n")},
		"zero port":      {DefaultPort: wrapperspb.UInt32(0)},
	} {
		_, err := s.CreateTarget(authCtx, &pbs.CreateTargetRequest{Item: newTarget(name, bad)})
		require.Error(t, err, name)
		assert.ErrorIs(t, err, handlers.ApiErrorWithCode(codes.InvalidArgument), name)
		assert.NotContains(t, err.Error(), "CANARY", name)
	}

	update := func(attrs *targets.HttpTargetAttributes, path string) error {
		_, err := s.UpdateTarget(authCtx, &pbs.UpdateTargetRequest{
			Id: id,
			Item: &targets.Target{
				Version: read().GetVersion(),
				Attrs:   &targets.Target_HttpTargetAttributes{HttpTargetAttributes: attrs},
			},
			UpdateMask: &field_mask.FieldMask{Paths: []string{path}},
		})
		return err
	}
	// The target has TLS settings, which have no effect over http.
	assert.ErrorIs(t, update(&targets.HttpTargetAttributes{Scheme: wrapperspb.String("http")}, "attributes.scheme"), handlers.ApiErrorWithCode(codes.InvalidArgument))
	require.Error(t, update(&targets.HttpTargetAttributes{}, "attributes.scheme"))
	assert.Equal(t, "https", read().GetHttpTargetAttributes().GetScheme().GetValue())

	store := credstatic.TestCredentialStore(t, conn, wrapper, proj.GetPublicId())
	cred := credstatic.TestUsernamePasswordCredential(t, conn, wrapper, "user", "canary-password", store.GetPublicId(), proj.GetPublicId())

	sessionRepo, err := session.NewRepository(ctx, rw, rw, testKms)
	require.NoError(t, err)
	authorize := func() *session.Session {
		corId, err := uuid.GenerateUUID()
		require.NoError(t, err)
		actx, err := event.NewCorrelationIdContext(authCtx, corId)
		require.NoError(t, err)
		resp, err := s.AuthorizeSession(actx, &pbs.AuthorizeSessionRequest{Id: id})
		require.NoError(t, err)
		assert.Equal(t, "http", resp.GetItem().GetType())
		assert.Empty(t, resp.GetItem().GetCredentials(), "an injected credential is not handed to the user")
		sess, _, err := sessionRepo.LookupSession(ctx, resp.GetItem().GetSessionId())
		require.NoError(t, err)
		return sess
	}

	before := authorize()
	assert.Equal(t, "http://app.internal.example.com:443", before.Endpoint)
	want := session.HttpUpstream{Scheme: "https", CaCertificate: ca, TlsServerName: "app.example.com"}
	assert.Equal(t, want, before.HttpUpstream)

	// Editing the target does not change the authorized session.
	require.NoError(t, update(&targets.HttpTargetAttributes{TlsServerName: wrapperspb.String("other.example.com")}, "attributes.tls_server_name"))
	require.NoError(t, update(&targets.HttpTargetAttributes{}, "attributes.ca_certificate"))
	_, err = s.AddTargetCredentialSources(authCtx, &pbs.AddTargetCredentialSourcesRequest{
		Id:                                     id,
		Version:                                read().GetVersion(),
		InjectedApplicationCredentialSourceIds: []string{cred.GetPublicId()},
	})
	require.NoError(t, err)
	// A second injected source is refused, as a session with two would be.
	cred2 := credstatic.TestUsernamePasswordCredential(t, conn, wrapper, "other", "canary-password", store.GetPublicId(), proj.GetPublicId())
	_, err = s.AddTargetCredentialSources(authCtx, &pbs.AddTargetCredentialSourcesRequest{
		Id:                                     id,
		Version:                                read().GetVersion(),
		InjectedApplicationCredentialSourceIds: []string{cred2.GetPublicId()},
	})
	assert.ErrorIs(t, err, handlers.ApiErrorWithCode(codes.InvalidArgument))
	_, err = s.SetTargetCredentialSources(authCtx, &pbs.SetTargetCredentialSourcesRequest{
		Id:                                     id,
		Version:                                read().GetVersion(),
		InjectedApplicationCredentialSourceIds: []string{cred.GetPublicId(), cred2.GetPublicId()},
	})
	assert.ErrorIs(t, err, handlers.ApiErrorWithCode(codes.InvalidArgument))
	assert.Equal(t, []string{cred.GetPublicId()}, read().GetInjectedApplicationCredentialSourceIds())

	unchanged, _, err := sessionRepo.LookupSession(ctx, before.PublicId)
	require.NoError(t, err)
	assert.Equal(t, want, unchanged.HttpUpstream)

	assert.Equal(t,
		session.HttpUpstream{Scheme: "https", TlsServerName: "other.example.com", InjectsCredential: true},
		authorize().HttpUpstream)

	// A json credential's token is stored for the worker as a bearer token.
	_, err = s.RemoveTargetCredentialSources(authCtx, &pbs.RemoveTargetCredentialSourcesRequest{
		Id:                                     id,
		Version:                                read().GetVersion(),
		InjectedApplicationCredentialSourceIds: []string{cred.GetPublicId()},
	})
	require.NoError(t, err)
	addJson := func(object map[string]any) string {
		secret, err := structpb.NewStruct(object)
		require.NoError(t, err)
		jsonCred := credstatic.TestJsonCredential(t, conn, wrapper, store.GetPublicId(), proj.GetPublicId(), credential.JsonObject{Struct: secret})
		_, err = s.SetTargetCredentialSources(authCtx, &pbs.SetTargetCredentialSourcesRequest{
			Id:                                     id,
			Version:                                read().GetVersion(),
			InjectedApplicationCredentialSourceIds: []string{jsonCred.GetPublicId()},
		})
		require.NoError(t, err)
		return jsonCred.GetPublicId()
	}
	addJson(map[string]any{"token": "canary-token"})
	stored, err := sessionRepo.ListSessionCredentials(ctx, proj.GetPublicId(), authorize().PublicId)
	require.NoError(t, err)
	require.Len(t, stored, 1)
	got := &serverpb.Credential{}
	require.NoError(t, proto.Unmarshal(stored[0], got))
	assert.Equal(t, "canary-token", got.GetBearerToken().GetToken())

	// Without a "token" string the session is refused.
	addJson(map[string]any{"value": "canary-value"})
	corId, err := uuid.GenerateUUID()
	require.NoError(t, err)
	actx, err := event.NewCorrelationIdContext(authCtx, corId)
	require.NoError(t, err)
	_, err = s.AuthorizeSession(actx, &pbs.AuthorizeSessionRequest{Id: id})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "canary-value")
}

// testCAPEM returns a freshly generated self-signed CA certificate.
func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
