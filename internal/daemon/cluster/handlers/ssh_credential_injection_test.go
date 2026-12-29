// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/registration"
	"github.com/hashicorp/nodeenrollment/rotation"
	nodeefile "github.com/hashicorp/nodeenrollment/storage/file"
	"github.com/hashicorp/nodeenrollment/types"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type staticSshLookup struct{ info SshTargetInfo }

func (s staticSshLookup) LookupSshTarget(context.Context, string) (SshTargetInfo, error) {
	return s.info, nil
}

func TestSshProtocolContextInjection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const canary = "canary-password"
	const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	info := SshTargetInfo{
		TargetId: "tssh_1", UpstreamAddress: "example.com:22", Features: SshFeaturesEnabled,
		InjectionRequired: true, PinnedHostKeys: []string{hostKey}, Expiration: time.Now().Add(time.Hour),
	}
	marshal := func(c *pbs.Credential) session.Credential {
		b, err := proto.Marshal(c)
		require.NoError(t, err)
		return b
	}
	password := &pbs.Credential{Credential: &pbs.Credential_UsernamePassword{
		UsernamePassword: &pbs.UsernamePassword{Username: "u", Password: canary},
	}}
	noCert := &pbs.Credential{Credential: &pbs.Credential_SshCertificate{
		SshCertificate: &pbs.SshCertificate{Username: "u", PrivateKey: canary},
	}}
	noKey := &pbs.Credential{Credential: &pbs.Credential_SshCertificate{
		SshCertificate: &pbs.SshCertificate{Username: "u", Certificate: "c"},
	}}
	req := &pbs.AuthorizeConnectionRequest{SessionId: "s_1", WorkerId: "w_1", SshCredentialInjectionSupported: true}
	encrypt := func(_ context.Context, workerId string, _ []byte) ([]byte, error) {
		return []byte("sealed-for-" + workerId), nil
	}
	call := func(info SshTargetInfo, inj ...sshInjection) (*pbs.SshSessionInput, error) {
		pc, err := NewSshProtocolContext(staticSshLookup{info}, inj...)(ctx, nil, nil, nil, req, nil, "sc_1", nil)
		if err != nil {
			assert.Nil(t, pc)
			return nil, err
		}
		out := &pbs.SshSessionInput{}
		require.NoError(t, pc.UnmarshalTo(out))
		return out, nil
	}
	creds := func(c ...*pbs.Credential) func(context.Context, string) ([]session.Credential, error) {
		return func(context.Context, string) ([]session.Credential, error) {
			var out []session.Credential
			for _, v := range c {
				out = append(out, marshal(v))
			}
			return out, nil
		}
	}

	got, err := call(info, sshInjection{credentials: creds(password), encrypt: encrypt})
	require.NoError(t, err)
	assert.Equal(t, "sealed-for-w_1", string(got.GetInjectedCredential()))

	// A stored credential is injected even if the target's sources changed
	// after the session was authorized: never a plain relay.
	changed := info
	changed.InjectionRequired, changed.Features = false, SshFeaturesDisabled
	got, err = call(changed, sshInjection{credentials: creds(password), encrypt: encrypt})
	require.NoError(t, err)
	assert.NotEmpty(t, got.GetInjectedCredential())

	noPolicy := info
	noPolicy.PinnedHostKeys = nil
	failing := func(context.Context, string) ([]session.Credential, error) { return nil, errors.New(canary) }
	for name, tc := range map[string]struct {
		info SshTargetInfo
		inj  []sshInjection
	}{
		"no injection wired":              {info, nil},
		"no credential":                   {info, []sshInjection{{credentials: creds(), encrypt: encrypt}}},
		"two credentials":                 {info, []sshInjection{{credentials: creds(password, password), encrypt: encrypt}}},
		"certificate without certificate": {info, []sshInjection{{credentials: creds(noCert), encrypt: encrypt}}},
		"certificate without key":         {info, []sshInjection{{credentials: creds(noKey), encrypt: encrypt}}},
		"lookup error":                    {info, []sshInjection{{credentials: failing, encrypt: encrypt}}},
		"no encrypt":                      {info, []sshInjection{{credentials: creds(password)}}},
		"encrypt error": {info, []sshInjection{{credentials: creds(password), encrypt: func(context.Context, string, []byte) ([]byte, error) {
			return nil, errors.New(canary)
		}}}},
		"no host key policy": {noPolicy, []sshInjection{{credentials: creds(password), encrypt: encrypt}}},
	} {
		_, err := call(tc.info, tc.inj...)
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), canary, name)
	}

	// An older worker does not set the field and gets no credential.
	req.SshCredentialInjectionSupported = false
	_, err = call(info, sshInjection{credentials: creds(password), encrypt: encrypt})
	require.Error(t, err)
}

// encryptForNode produces what a worker's node credentials decrypt.
func TestEncryptForNode(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	storage, err := nodeefile.New(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, storage.Cleanup(ctx)) })
	_, err = rotation.RotateRootCertificates(ctx, storage)
	require.NoError(t, err)
	creds, err := types.NewNodeCredentials(ctx, storage)
	require.NoError(t, err)
	fetch, err := creds.CreateFetchNodeCredentialsRequest(ctx)
	require.NoError(t, err)
	_, err = registration.AuthorizeNode(ctx, storage, fetch)
	require.NoError(t, err)
	resp, err := registration.FetchNodeCredentials(ctx, storage, fetch)
	require.NoError(t, err)
	creds, err = creds.HandleFetchNodeCredentialsResponse(ctx, storage, resp)
	require.NoError(t, err)
	keyId, err := nodeenrollment.KeyIdFromPkix(creds.CertificatePublicKeyPkix)
	require.NoError(t, err)

	plain, err := proto.Marshal(&pbs.SshInjectedCredential{Username: "u", Password: "canary-password"})
	require.NoError(t, err)
	sealed, err := encryptForNode(ctx, storage, keyId, plain)
	require.NoError(t, err)
	assert.NotContains(t, string(sealed), "canary-password")
	got := &pbs.SshInjectedCredential{}
	require.NoError(t, nodeenrollment.DecryptMessage(ctx, sealed, creds, got))
	assert.Equal(t, "canary-password", got.GetPassword())

	_, err = encryptForNode(ctx, storage, "unknown", plain)
	assert.ErrorIs(t, err, errSshInjection)
}

// A stored certificate credential reaches the worker's session handler config
// with its private key and certificate.
func TestSshInjectedArgsCertificate(t *testing.T) {
	t.Parallel()
	raw, err := proto.Marshal(&pbs.Credential{Credential: &pbs.Credential_SshCertificate{
		SshCertificate: &pbs.SshCertificate{Username: "u", PrivateKey: "key", Certificate: "cert"},
	}})
	require.NoError(t, err)
	got, err := sshInjectedArgs(raw)
	require.NoError(t, err)
	assert.Equal(t, "u", string(got.Username))
	assert.Equal(t, "key", string(got.PrivateKey))
	assert.Equal(t, "cert", string(got.Certificate))
	assert.Empty(t, got.Password)
}
