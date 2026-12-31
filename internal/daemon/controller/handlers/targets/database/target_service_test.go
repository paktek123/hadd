// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package database_test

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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/protobuf/field_mask"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/paktek123/hadd/globals"
	talias "github.com/paktek123/hadd/internal/alias/target"
	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/credential"
	credstatic "github.com/paktek123/hadd/internal/credential/static"
	"github.com/paktek123/hadd/internal/credential/vault"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	targetservice "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets"
	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/database"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	authpb "github.com/paktek123/hadd/internal/gen/controller/auth"
	hostplugin "github.com/paktek123/hadd/internal/host/plugin"
	hoststatic "github.com/paktek123/hadd/internal/host/static"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/requests"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
)

// databaseTestService builds the target service, so that database targets go through the real registered handler.
func databaseTestService(t *testing.T, ctx context.Context, conn *db.DB, kms *kms.Kms, wrapper wrapping.Wrapper) (targetservice.Service, error) {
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

// TestDatabaseTargetService creates, reads and updates postgres, mysql,
// mongodb and redis targets through the target service, and authorizes a session with an injected
// user name and password.
func TestDatabaseTargetService(t *testing.T) {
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

	s, err := databaseTestService(t, ctx, conn, testKms, wrapper)
	require.NoError(t, err)
	requestContext := context.WithValue(ctx, requests.ContextRequestInformationKey, &requests.RequestContext{})
	authCtx := auth.NewVerifierContext(requestContext, iamRepoFn, tokenRepoFn, serversRepoFn, testKms, &authpb.RequestInfo{
		TokenFormat: uint32(auth.AuthTokenTypeBearer),
		PublicId:    at.GetPublicId(),
		Token:       at.GetToken(),
	})

	store := credstatic.TestCredentialStore(t, conn, wrapper, proj.GetPublicId())
	cred := credstatic.TestUsernamePasswordCredential(t, conn, wrapper, "app", "canary-password", store.GetPublicId(), proj.GetPublicId())
	cred2 := credstatic.TestUsernamePasswordCredential(t, conn, wrapper, "other", "canary-password", store.GetPublicId(), proj.GetPublicId())
	secret, err := structpb.NewStruct(map[string]any{"token": "canary-token"})
	require.NoError(t, err)
	jsonCred := credstatic.TestJsonCredential(t, conn, wrapper, store.GetPublicId(), proj.GetPublicId(), credential.JsonObject{Struct: secret})
	ca := testCAPEM(t)

	types := []struct {
		subtype string
		prefix  string
		port    uint32
		attrs   func(*targets.Target, uint32, string, string)
		read    func(*targets.Target) attributeValues
	}{
		{
			subtype: "postgres", prefix: globals.PostgresTargetPrefix, port: 5432,
			attrs: func(out *targets.Target, port uint32, ca, name string) {
				a := &targets.PostgresTargetAttributes{CaCertificate: optional(ca), TlsServerName: optional(name)}
				if port != 0 {
					a.DefaultPort = wrapperspb.UInt32(port)
				}
				out.Attrs = &targets.Target_PostgresTargetAttributes{PostgresTargetAttributes: a}
			},
			read: func(t *targets.Target) attributeValues { return t.GetPostgresTargetAttributes() },
		},
		{
			subtype: "mysql", prefix: globals.MysqlTargetPrefix, port: 3306,
			attrs: func(out *targets.Target, port uint32, ca, name string) {
				a := &targets.MysqlTargetAttributes{CaCertificate: optional(ca), TlsServerName: optional(name)}
				if port != 0 {
					a.DefaultPort = wrapperspb.UInt32(port)
				}
				out.Attrs = &targets.Target_MysqlTargetAttributes{MysqlTargetAttributes: a}
			},
			read: func(t *targets.Target) attributeValues { return t.GetMysqlTargetAttributes() },
		},
		{
			subtype: "mongodb", prefix: globals.MongodbTargetPrefix, port: 27017,
			attrs: func(out *targets.Target, port uint32, ca, name string) {
				a := &targets.MongodbTargetAttributes{CaCertificate: optional(ca), TlsServerName: optional(name)}
				if port != 0 {
					a.DefaultPort = wrapperspb.UInt32(port)
				}
				out.Attrs = &targets.Target_MongodbTargetAttributes{MongodbTargetAttributes: a}
			},
			read: func(t *targets.Target) attributeValues { return t.GetMongodbTargetAttributes() },
		},
		{
			subtype: "redis", prefix: globals.RedisTargetPrefix, port: 6379,
			attrs: func(out *targets.Target, port uint32, ca, name string) {
				a := &targets.RedisTargetAttributes{CaCertificate: optional(ca), TlsServerName: optional(name)}
				if port != 0 {
					a.DefaultPort = wrapperspb.UInt32(port)
				}
				out.Attrs = &targets.Target_RedisTargetAttributes{RedisTargetAttributes: a}
			},
			read: func(t *targets.Target) attributeValues { return t.GetRedisTargetAttributes() },
		},
		{
			subtype: "mssql", prefix: globals.MssqlTargetPrefix, port: 1433,
			attrs: func(out *targets.Target, port uint32, ca, name string) {
				a := &targets.MssqlTargetAttributes{CaCertificate: optional(ca), TlsServerName: optional(name)}
				if port != 0 {
					a.DefaultPort = wrapperspb.UInt32(port)
				}
				out.Attrs = &targets.Target_MssqlTargetAttributes{MssqlTargetAttributes: a}
			},
			read: func(t *targets.Target) attributeValues { return t.GetMssqlTargetAttributes() },
		},
	}
	sessionRepo, err := session.NewRepository(ctx, rw, rw, testKms)
	require.NoError(t, err)
	for _, tt := range types {
		t.Run(tt.subtype, func(t *testing.T) {
			newTarget := func(name string) *targets.Target {
				return &targets.Target{
					ScopeId: proj.GetPublicId(),
					Name:    wrapperspb.String(name),
					Type:    tt.subtype,
					Address: wrapperspb.String("db.internal.example.com"),
				}
			}

			// Attributes may be left out; the port is the server's usual one.
			plain, err := s.CreateTarget(authCtx, &pbs.CreateTargetRequest{Item: newTarget(tt.subtype + "-plain")})
			require.NoError(t, err)
			assert.Equal(t, tt.port, tt.read(plain.GetItem()).GetDefaultPort().GetValue())

			item := newTarget(tt.subtype + "-secure")
			tt.attrs(item, 0, ca, "db.example.com")
			created, err := s.CreateTarget(authCtx, &pbs.CreateTargetRequest{Item: item})
			require.NoError(t, err)
			id := created.GetItem().GetId()
			require.True(t, strings.HasPrefix(id, tt.prefix+"_"), id)

			read := func() *targets.Target {
				got, err := s.GetTarget(authCtx, &pbs.GetTargetRequest{Id: id})
				require.NoError(t, err)
				return got.GetItem()
			}
			attrs := tt.read(read())
			assert.Equal(t, tt.port, attrs.GetDefaultPort().GetValue())
			assert.Equal(t, ca, attrs.GetCaCertificate().GetValue())
			assert.Equal(t, "db.example.com", attrs.GetTlsServerName().GetValue())

			for name, bad := range map[string]string{
				"private key": "-----BEGIN PRIVATE KEY-----\nCANARY\n-----END PRIVATE KEY-----\n",
				"not pem":     "CANARY",
			} {
				item := newTarget(tt.subtype + name)
				tt.attrs(item, 0, bad, "")
				_, err := s.CreateTarget(authCtx, &pbs.CreateTargetRequest{Item: item})
				require.Error(t, err, name)
				assert.ErrorIs(t, err, handlers.ApiErrorWithCode(codes.InvalidArgument), name)
				assert.NotContains(t, err.Error(), "CANARY", name)
			}

			update := &targets.Target{Version: read().GetVersion()}
			tt.attrs(update, 15000, "", "other.example.com")
			_, err = s.UpdateTarget(authCtx, &pbs.UpdateTargetRequest{
				Id: id, Item: update,
				UpdateMask: &field_mask.FieldMask{Paths: []string{"attributes.default_port", "attributes.tls_server_name"}},
			})
			require.NoError(t, err)
			attrs = tt.read(read())
			assert.Equal(t, uint32(15000), attrs.GetDefaultPort().GetValue())
			assert.Equal(t, "other.example.com", attrs.GetTlsServerName().GetValue())
			assert.Equal(t, ca, attrs.GetCaCertificate().GetValue())

			// Only a user name and password can be injected, and nothing is brokered.
			add := func(brokered, injected []string) error {
				_, err := s.AddTargetCredentialSources(authCtx, &pbs.AddTargetCredentialSourcesRequest{
					Id:                                     id,
					Version:                                read().GetVersion(),
					BrokeredCredentialSourceIds:            brokered,
					InjectedApplicationCredentialSourceIds: injected,
				})
				return err
			}
			require.Error(t, add(nil, []string{jsonCred.GetPublicId()}))
			require.Error(t, add([]string{cred.GetPublicId()}, nil))
			_, err = s.SetTargetCredentialSources(authCtx, &pbs.SetTargetCredentialSourcesRequest{
				Id:                                     id,
				Version:                                read().GetVersion(),
				InjectedApplicationCredentialSourceIds: []string{jsonCred.GetPublicId()},
			})
			require.Error(t, err)
			// One injected source at most: a session with two is refused.
			set := func(injected ...string) error {
				_, err := s.SetTargetCredentialSources(authCtx, &pbs.SetTargetCredentialSourcesRequest{
					Id:                                     id,
					Version:                                read().GetVersion(),
					InjectedApplicationCredentialSourceIds: injected,
				})
				return err
			}
			tooMany := func(err error) {
				t.Helper()
				assert.ErrorIs(t, err, handlers.ApiErrorWithCode(codes.InvalidArgument))
			}
			tooMany(add(nil, []string{cred.GetPublicId(), cred2.GetPublicId()}))
			tooMany(set(cred.GetPublicId(), cred2.GetPublicId()))
			assert.Empty(t, read().GetInjectedApplicationCredentialSourceIds())
			require.NoError(t, add(nil, []string{cred.GetPublicId()}))
			tooMany(add(nil, []string{cred2.GetPublicId()}))
			assert.Equal(t, []string{cred.GetPublicId()}, read().GetInjectedApplicationCredentialSourceIds())
			// Replacing the one source is allowed.
			require.NoError(t, set(cred2.GetPublicId()))

			corId, err := uuid.GenerateUUID()
			require.NoError(t, err)
			actx, err := event.NewCorrelationIdContext(authCtx, corId)
			require.NoError(t, err)
			resp, err := s.AuthorizeSession(actx, &pbs.AuthorizeSessionRequest{Id: id})
			require.NoError(t, err)
			assert.Equal(t, tt.subtype, resp.GetItem().GetType())
			assert.Empty(t, resp.GetItem().GetCredentials(), "an injected credential is not handed to the user")
			sess, _, err := sessionRepo.LookupSession(ctx, resp.GetItem().GetSessionId())
			require.NoError(t, err)
			assert.Equal(t, tt.subtype+"://db.internal.example.com:15000", sess.Endpoint)
			assert.Equal(t, session.DatabaseUpstream{CaCertificate: ca, TlsServerName: "other.example.com"}, sess.DatabaseUpstream)
		})
	}
}

// attributeValues is what the attributes of both types have.
type attributeValues interface {
	GetDefaultPort() *wrapperspb.UInt32Value
	GetCaCertificate() *wrapperspb.StringValue
	GetTlsServerName() *wrapperspb.StringValue
}

func optional(s string) *wrapperspb.StringValue {
	if s == "" {
		return nil
	}
	return wrapperspb.String(s)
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
