// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"errors"
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/paktek123/hadd/internal/target"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeTrustTarget struct {
	target.Target
	err error
}

func (f fakeTrustTarget) TLSTrust(context.Context) (string, string, error) {
	return "fake-ca", "kube.example.com", f.err
}

func TestSetSessionTLSTrust(t *testing.T) {
	ctx := context.Background()
	sad := &pb.SessionAuthorizationData{}
	require.NoError(t, setSessionTLSTrust(ctx, fakeTrustTarget{}, sad))
	assert.Equal(t, "fake-ca", sad.CaCertificate)
	assert.Equal(t, "kube.example.com", sad.TlsServerName)

	sad = &pb.SessionAuthorizationData{}
	assert.Error(t, setSessionTLSTrust(ctx, fakeTrustTarget{err: errors.New("bad")}, sad))
	assert.Empty(t, sad.CaCertificate)

	require.NoError(t, setSessionTLSTrust(ctx, nil, sad))
	assert.Empty(t, sad.TlsServerName)
}
