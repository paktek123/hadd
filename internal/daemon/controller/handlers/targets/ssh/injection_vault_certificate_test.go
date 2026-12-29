// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh_test

import (
	"bytes"
	"context"
	"testing"

	credlibpb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/credentiallibraries"
	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/credential/vault"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/credentiallibraries"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	authpb "github.com/paktek123/hadd/internal/gen/controller/auth"
	serverpb "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/requests"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cryptossh "golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// An ssh target with a Vault SSH certificate library as its injected source,
// against a real Vault: each session gets its own certificate, signed by the
// Vault CA, which is kept for the worker and not given to the client.
func TestAuthorizeSessionVaultSshCertificate(t *testing.T) {
	event.TestWithoutEventing(t)
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kms := kms.TestKms(t, conn, wrapper)
	server.TestUseCommunityFilterWorkersFn(t)

	sche := scheduler.TestScheduler(t, conn, wrapper)
	require.NoError(t, vault.RegisterJobs(ctx, sche, rw, rw, kms))
	iamRepo := iam.TestRepo(t, conn, wrapper)
	iamRepoFn := func() (*iam.Repository, error) { return iamRepo, nil }
	vaultRepoFn := func() (*vault.Repository, error) { return vault.NewRepository(ctx, rw, rw, kms, sche) }
	sessionRepo, err := session.NewRepository(ctx, rw, rw, kms)
	require.NoError(t, err)

	s, err := testService(t, ctx, conn, kms, wrapper)
	require.NoError(t, err)
	libraries, err := credentiallibraries.NewService(ctx, iamRepoFn, vaultRepoFn, 1000)
	require.NoError(t, err)

	org, proj := iam.TestScopes(t, iamRepo)
	at := authtoken.TestAuthToken(t, conn, kms, org.GetPublicId())
	ctx = auth.NewVerifierContext(requests.NewRequestContext(ctx),
		iamRepoFn,
		func() (*authtoken.Repository, error) { return authtoken.NewRepository(ctx, rw, rw, kms) },
		func() (*server.Repository, error) { return server.NewRepository(ctx, rw, rw, kms) },
		kms,
		&authpb.RequestInfo{
			Token:       at.GetToken(),
			TokenFormat: uint32(auth.AuthTokenTypeBearer),
			PublicId:    at.GetPublicId(),
		})
	role := iam.TestRole(t, conn, proj.GetPublicId())
	_ = iam.TestUserRole(t, conn, role.GetPublicId(), at.GetIamUserId())
	_ = iam.TestRoleGrant(t, conn, role.GetPublicId(), "ids=*;type=*;actions=*")

	v := vault.NewTestVaultServer(t)
	ca := v.MountSSH(t)
	caKey, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(ca.Data["public_key"].(string)))
	require.NoError(t, err)
	secret, token := v.CreateToken(t, vault.WithPolicies([]string{"default", "boundary-controller", "ssh"}))
	store := vault.TestCredentialStore(t, conn, wrapper, proj.GetPublicId(), v.Addr, token, secret.Auth.Accessor)

	library, err := libraries.CreateCredentialLibrary(ctx, &pbs.CreateCredentialLibraryRequest{Item: &credlibpb.CredentialLibrary{
		CredentialStoreId: store.GetPublicId(),
		Type:              vault.SSHCertificateLibrarySubtype.String(),
		Attrs: &credlibpb.CredentialLibrary_VaultSshCertificateCredentialLibraryAttributes{
			VaultSshCertificateCredentialLibraryAttributes: &credlibpb.VaultSSHCertificateCredentialLibraryAttributes{
				Path:     wrapperspb.String("ssh/sign/boundary"),
				Username: wrapperspb.String("deploy"),
			},
		},
	}})
	require.NoError(t, err)

	const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	created, err := s.CreateTarget(ctx, &pbs.CreateTargetRequest{Item: &pb.Target{
		ScopeId: proj.GetPublicId(),
		Name:    wrapperspb.String("certificate"),
		Type:    ssh.Subtype.String(),
		Address: wrapperspb.String("127.0.0.1"),
		Attrs: &pb.Target_SshTargetAttributes{SshTargetAttributes: &pb.SshTargetAttributes{
			DefaultPort:       wrapperspb.UInt32(22),
			HostKeyPolicyKeys: []string{hostKey},
		}},
	}})
	require.NoError(t, err)
	_, err = s.AddTargetCredentialSources(ctx, &pbs.AddTargetCredentialSourcesRequest{
		Id:                                     created.GetItem().GetId(),
		Version:                                created.GetItem().GetVersion(),
		InjectedApplicationCredentialSourceIds: []string{library.GetItem().GetId()},
	})
	require.NoError(t, err)
	server.TestKmsWorker(t, conn, wrapper)

	ctx, err = event.NewCorrelationIdContext(ctx, "11111111-2222-3333-4444-555555555555")
	require.NoError(t, err)

	var certificates []*serverpb.SshCertificate
	for range 2 {
		res, err := s.AuthorizeSession(ctx, &pbs.AuthorizeSessionRequest{Id: created.GetItem().GetId()})
		require.NoError(t, err)
		assert.Empty(t, res.GetItem().GetCredentials(), "an injected credential must not reach the client")

		stored, err := sessionRepo.ListSessionCredentials(ctx, proj.GetPublicId(), res.GetItem().GetSessionId())
		require.NoError(t, err)
		require.Len(t, stored, 1)
		var c serverpb.Credential
		require.NoError(t, proto.Unmarshal(stored[0], &c))
		got := c.GetSshCertificate()
		require.NotNil(t, got, "not a certificate credential")
		certificates = append(certificates, got)

		assert.Equal(t, "deploy", got.GetUsername())
		public, _, _, _, err := cryptossh.ParseAuthorizedKey([]byte(got.GetCertificate()))
		require.NoError(t, err)
		cert, ok := public.(*cryptossh.Certificate)
		require.True(t, ok, "not an ssh certificate")
		assert.Equal(t, uint32(cryptossh.UserCert), cert.CertType)
		assert.Contains(t, cert.ValidPrincipals, "deploy")
		checker := &cryptossh.CertChecker{IsUserAuthority: func(k cryptossh.PublicKey) bool {
			return bytes.Equal(k.Marshal(), caKey.Marshal())
		}}
		assert.True(t, checker.IsUserAuthority(cert.SignatureKey), "not signed by the Vault CA")
		assert.NoError(t, checker.CheckCert("deploy", cert), "the certificate does not verify now")

		// The private key the worker gets is the one that was certified.
		signer, err := cryptossh.ParsePrivateKey([]byte(got.GetPrivateKey()))
		require.NoError(t, err)
		assert.Equal(t, cert.Key.Marshal(), signer.PublicKey().Marshal())
	}
	assert.NotEqual(t, certificates[0].GetCertificate(), certificates[1].GetCertificate())
	assert.NotEqual(t, certificates[0].GetPrivateKey(), certificates[1].GetPrivateKey(), "each session needs its own key")
}
