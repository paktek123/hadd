// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
	"github.com/paktek123/hadd/internal/daemon/worker/session"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type specSession struct{ session.Session }

func (specSession) GetId() string       { return "s_1" }
func (specSession) GetUserId() string   { return "u_1" }
func (specSession) GetTargetId() string { return "tssh_1" }
func (specSession) GetEndpoint() string { return "ssh://example.com:22" }

type specManager struct{ session.Manager }

func (specManager) Get(id string) session.Session {
	if id != "s_1" {
		return nil
	}
	return specSession{}
}

func TestManagedSessionSource(t *testing.T) {
	ctx := context.Background()
	var m session.Manager
	src := &managedSessionSource{
		manager:  func() session.Manager { return m },
		workerId: func() string { return "w_1" },
	}
	var credErr error
	src.credentials = func(context.Context, string) ([]*pbs.RecordingCredential, error) {
		return []*pbs.RecordingCredential{{
			Kind: pbs.RecordingCredential_KIND_STATIC_USERNAME_PASSWORD, PublicId: "credup_1",
			Username: "u", CredentialStoreId: "csst_1", ProjectId: "p_1",
		}}, credErr
	}

	_, err := src.SessionMeta(ctx, "s_1")
	require.ErrorIs(t, err, ErrRecordingSpec, "no manager yet")

	m = specManager{}
	got, err := src.SessionMeta(ctx, "s_1")
	require.NoError(t, err)
	assert.Equal(t, "s_1", got.PublicId)
	assert.Equal(t, "u_1", got.User.PublicId)
	assert.Equal(t, "tssh_1", got.Target.PublicId)
	assert.Equal(t, "w_1", got.Worker.PublicId)
	require.Len(t, got.StaticUsernamePasswordCredentials, 1)
	assert.Equal(t, "credup_1", got.StaticUsernamePasswordCredentials[0].PublicId)
	assert.Equal(t, "csst_1", got.StaticUsernamePasswordCredentials[0].CredentialStore.PublicId)
	assert.Empty(t, got.StaticUsernamePasswordCredentials[0].PasswordHmac)

	credErr = errors.New("controller unreachable")
	_, err = src.SessionMeta(ctx, "s_1")
	require.ErrorIs(t, err, ErrRecordingSpec, "credentials unknown")
	credErr = nil

	_, err = src.SessionMeta(ctx, "s_2")
	require.ErrorIs(t, err, ErrRecordingSpec, "unknown session")

	src.workerId = func() string { return "" }
	_, err = src.SessionMeta(ctx, "s_1")
	require.ErrorIs(t, err, ErrRecordingSpec, "unknown worker id")
}

func TestSshSpecProviderFor(t *testing.T) {
	src := &managedSessionSource{}
	assert.Nil(t, sshSpecProviderFor(nil, src, nil))
	assert.Nil(t, sshSpecProviderFor(kms.TestWrapper(t), nil, nil))
	require.NotNil(t, sshSpecProviderFor(kms.TestWrapper(t), src, nil))

	// Specs alone never installs the factory: the finalizer is missing.
	d := sshRecordingDepsFor(nil, nil)
	d.Specs = sshSpecProviderFor(kms.TestWrapper(t), src, nil)
	installed, err := installSSHRecording(context.Background(), d, nil)
	require.NoError(t, err)
	assert.False(t, installed)
}

func TestAddRecordingCredential(t *testing.T) {
	sm := &bsr.SessionMeta{}
	for _, c := range []*pbs.RecordingCredential{
		{Kind: pbs.RecordingCredential_KIND_UNSPECIFIED, PublicId: "x_1"},
		{Kind: pbs.RecordingCredential_KIND_STATIC_USERNAME_PASSWORD},
	} {
		addRecordingCredential(sm, c)
	}
	assert.Equal(t, &bsr.SessionMeta{}, sm, "an unknown kind or a missing id names nothing")

	for kind := range pbs.RecordingCredential_Kind_name {
		if kind != 0 {
			addRecordingCredential(sm, &pbs.RecordingCredential{Kind: pbs.RecordingCredential_Kind(kind), PublicId: "x_1"})
		}
	}
	assert.Len(t, sm.StaticUsernamePasswordCredentials, 1)
	assert.Len(t, sm.StaticSshPrivateKeyCredentials, 1)
	assert.Len(t, sm.StaticJSONCredentials, 1)
	assert.Len(t, sm.VaultGenericLibraries, 1)
	assert.Len(t, sm.VaultSshCertificateLibraries, 1)
}
