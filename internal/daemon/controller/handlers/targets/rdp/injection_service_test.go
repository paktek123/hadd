// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rdp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/hashicorp/go-uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/protobuf/field_mask"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/credential"
	credstatic "github.com/paktek123/hadd/internal/credential/static"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	authpb "github.com/paktek123/hadd/internal/gen/controller/auth"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	hostplugin "github.com/paktek123/hadd/internal/plugin"
	"github.com/paktek123/hadd/internal/requests"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
)

// TestInjectedCredential sets the TLS trust of an rdp target, attaches one
// injected credential through the service and authorizes a session.
func TestInjectedCredential(t *testing.T) {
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

	s, err := testService(t, ctx, conn, testKms, wrapper)
	require.NoError(t, err)
	requestContext := context.WithValue(ctx, requests.ContextRequestInformationKey, &requests.RequestContext{})
	authCtx := auth.NewVerifierContext(requestContext, iamRepoFn, tokenRepoFn, serversRepoFn, testKms, &authpb.RequestInfo{
		TokenFormat: uint32(auth.AuthTokenTypeBearer),
		PublicId:    at.GetPublicId(),
		Token:       at.GetToken(),
	})

	ca := injectionTestCA(t)
	item := func(name string, attrs *pb.RdpTargetAttributes) *pb.Target {
		return &pb.Target{
			ScopeId: proj.GetPublicId(),
			Name:    wrapperspb.String(name),
			Type:    "rdp",
			Address: wrapperspb.String("win.internal.example.com"),
			Attrs:   &pb.Target_RdpTargetAttributes{RdpTargetAttributes: attrs},
		}
	}
	invalid := func(err error) {
		t.Helper()
		assert.ErrorIs(t, err, handlers.ApiErrorWithCode(codes.InvalidArgument))
		assert.NotContains(t, err.Error(), "CANARY")
	}
	for name, bad := range map[string]string{
		"private-key": "-----BEGIN PRIVATE KEY-----\nCANARY\n-----END PRIVATE KEY-----\n",
		"with-key":    ca + "-----BEGIN PRIVATE KEY-----\nCANARY\n-----END PRIVATE KEY-----\n",
		"not-pem":     "CANARY",
	} {
		_, err := s.CreateTarget(authCtx, &pbs.CreateTargetRequest{Item: item(name, &pb.RdpTargetAttributes{CaCertificate: wrapperspb.String(bad)})})
		invalid(err)
	}

	created, err := s.CreateTarget(authCtx, &pbs.CreateTargetRequest{Item: item("win", &pb.RdpTargetAttributes{
		CaCertificate: wrapperspb.String(ca),
		TlsServerName: wrapperspb.String("win.example.com"),
	})})
	require.NoError(t, err)
	id := created.GetItem().GetId()
	read := func() *pb.Target {
		got, err := s.GetTarget(authCtx, &pbs.GetTargetRequest{Id: id})
		require.NoError(t, err)
		return got.GetItem()
	}
	assert.Equal(t, ca, read().GetRdpTargetAttributes().GetCaCertificate().GetValue())

	update := func(attrs *pb.RdpTargetAttributes, path string) error {
		_, err := s.UpdateTarget(authCtx, &pbs.UpdateTargetRequest{
			Id: id,
			Item: &pb.Target{
				Version: read().GetVersion(),
				Attrs:   &pb.Target_RdpTargetAttributes{RdpTargetAttributes: attrs},
			},
			UpdateMask: &field_mask.FieldMask{Paths: []string{path}},
		})
		return err
	}
	invalid(update(&pb.RdpTargetAttributes{CaCertificate: wrapperspb.String("CANARY")}, "attributes.ca_certificate"))
	require.NoError(t, update(&pb.RdpTargetAttributes{TlsServerName: wrapperspb.String("other.example.com")}, "attributes.tls_server_name"))
	assert.Equal(t, "other.example.com", read().GetRdpTargetAttributes().GetTlsServerName().GetValue())
	assert.Equal(t, ca, read().GetRdpTargetAttributes().GetCaCertificate().GetValue())

	store := credstatic.TestCredentialStore(t, conn, wrapper, proj.GetPublicId())
	cred := credstatic.TestUsernamePasswordCredential(t, conn, wrapper, "user", "canary-password", store.GetPublicId(), proj.GetPublicId())
	domainCred := credstatic.TestUsernamePasswordDomainCredential(t, conn, wrapper, "user", "canary-password", "corp", store.GetPublicId(), proj.GetPublicId())
	secret, err := structpb.NewStruct(map[string]any{"token": "CANARY"})
	require.NoError(t, err)
	jsonCred := credstatic.TestJsonCredential(t, conn, wrapper, store.GetPublicId(), proj.GetPublicId(), credential.JsonObject{Struct: secret})

	add := func(ids ...string) error {
		_, err := s.AddTargetCredentialSources(authCtx, &pbs.AddTargetCredentialSourcesRequest{
			Id: id, Version: read().GetVersion(), InjectedApplicationCredentialSourceIds: ids,
		})
		return err
	}
	invalid(add(jsonCred.GetPublicId()))
	invalid(add(cred.GetPublicId(), domainCred.GetPublicId()))
	require.NoError(t, add(domainCred.GetPublicId()))
	invalid(add(cred.GetPublicId()))
	assert.Equal(t, []string{domainCred.GetPublicId()}, read().GetInjectedApplicationCredentialSourceIds())

	corId, err := uuid.GenerateUUID()
	require.NoError(t, err)
	actx, err := event.NewCorrelationIdContext(authCtx, corId)
	require.NoError(t, err)
	resp, err := s.AuthorizeSession(actx, &pbs.AuthorizeSessionRequest{Id: id})
	require.NoError(t, err)
	assert.Empty(t, resp.GetItem().GetCredentials(), "an injected credential is not handed to the user")
	sessionRepo, err := session.NewRepository(ctx, rw, rw, testKms)
	require.NoError(t, err)
	sess, _, err := sessionRepo.LookupSession(ctx, resp.GetItem().GetSessionId())
	require.NoError(t, err)
	assert.Equal(t, session.RdpUpstream{CaCertificate: ca, TlsServerName: "other.example.com", InjectsCredential: true}, sess.RdpUpstream)
	stored, err := sessionRepo.ListSessionCredentials(ctx, proj.GetPublicId(), sess.PublicId)
	require.NoError(t, err)
	assert.Len(t, stored, 1)

	// Recording is enabled on a target with an injected credential, which can
	// then not be removed.
	plg := hostplugin.TestPlugin(t, conn, "rdp-recording-test", hostplugin.WithStorageFlag(true))
	_, err = rw.DoTx(ctx, 0, db.ExpBackoff{}, func(_ db.Reader, w db.Writer) error {
		if _, err := w.Exec(ctx, `insert into storage_plugin_storage_bucket
			(public_id, scope_id, plugin_id, bucket_name, worker_filter, secrets_hmac, storage_bucket_credential_id)
			values ('sb_rdprecord1', 'global', ?, 'bucket', '"x" in "/tags/x"', 'hmac', 'sbc_rdprecord1')`,
			[]any{plg.GetPublicId()}); err != nil {
			return err
		}
		_, err := w.Exec(ctx, `insert into storage_bucket_credential (private_id, storage_bucket_id)
			values ('sbc_rdprecord1', 'sb_rdprecord1')`, nil)
		return err
	})
	require.NoError(t, err)
	record := func(enable bool, bucket string) error {
		_, err := s.UpdateTarget(authCtx, &pbs.UpdateTargetRequest{
			Id: id,
			Item: &pb.Target{
				Version: read().GetVersion(),
				Attrs: &pb.Target_RdpTargetAttributes{RdpTargetAttributes: &pb.RdpTargetAttributes{
					EnableSessionRecording: wrapperspb.Bool(enable),
					StorageBucketId:        wrapperspb.String(bucket),
				}},
			},
			UpdateMask: &field_mask.FieldMask{Paths: []string{"attributes.enable_session_recording", "attributes.storage_bucket_id"}},
		})
		return err
	}
	remove := func() error {
		_, err := s.RemoveTargetCredentialSources(authCtx, &pbs.RemoveTargetCredentialSourcesRequest{
			Id: id, Version: read().GetVersion(), InjectedApplicationCredentialSourceIds: []string{domainCred.GetPublicId()},
		})
		return err
	}
	invalid(record(true, ""))
	require.NoError(t, record(true, "sb_rdprecord1"))
	assert.True(t, read().GetRdpTargetAttributes().GetEnableSessionRecording().GetValue())
	assert.Equal(t, "sb_rdprecord1", read().GetRdpTargetAttributes().GetStorageBucketId().GetValue())
	invalid(remove())
	_, err = s.SetTargetCredentialSources(authCtx, &pbs.SetTargetCredentialSourcesRequest{Id: id, Version: read().GetVersion()})
	invalid(err)
	require.NoError(t, record(false, ""))
	assert.Nil(t, read().GetRdpTargetAttributes().GetEnableSessionRecording())
	assert.Nil(t, read().GetRdpTargetAttributes().GetStorageBucketId())
	require.NoError(t, remove())
	invalid(record(true, "sb_rdprecord1"))
}

// injectionTestCA returns a freshly generated self-signed CA certificate.
func injectionTestCA(t *testing.T) string {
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
