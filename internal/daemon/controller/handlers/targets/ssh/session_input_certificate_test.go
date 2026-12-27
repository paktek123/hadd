// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"strings"
	"testing"

	workerssh "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBuildSessionInput_InjectedCertificate(t *testing.T) {
	ctx := context.Background()
	const canary = "CANARYSECRETVALUE"

	a := validArgs(t)
	a.InjectedCredential = &InjectedCredentialArgs{Username: []byte("deploy"), PrivateKey: []byte("fake-key"), Certificate: []byte("fake-cert")}
	a.Encrypt = xorSeal
	msg, err := BuildSessionInput(ctx, a)
	require.NoError(t, err)
	cfg, _, err := workerssh.DecodeSessionInput(ctx, xorOpen, msg)
	require.NoError(t, err)
	assert.Equal(t, []byte("fake-key"), cfg.Credential.PrivateKey)
	assert.Equal(t, []byte("fake-cert"), cfg.Credential.Certificate)

	big := []byte(strings.Repeat("c", maxInjectedCertificateLength+1))
	for name, c := range map[string]*InjectedCredentialArgs{
		"no private key": {Username: []byte("u"), Certificate: []byte(canary)},
		"with password":  {Username: []byte("u"), Password: []byte(canary), Certificate: []byte("c")},
		"too large":      {Username: []byte("u"), PrivateKey: []byte(canary), Certificate: big},
	} {
		plain := &services.SshInjectedCredential{
			Username: string(c.Username), Password: string(c.Password),
			PrivateKey: append([]byte(nil), c.PrivateKey...), Certificate: append([]byte(nil), c.Certificate...),
		}
		a := validArgs(t)
		a.InjectedCredential, a.Encrypt = c, xorSeal
		_, err := BuildSessionInput(ctx, a)
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), canary, name)

		// The decoder refuses the same shapes on its own.
		raw, err := proto.Marshal(plain)
		require.NoError(t, err)
		sealed, _ := xorSeal(ctx, raw)
		b := validArgs(t)
		b.InjectedCredential = &InjectedCredentialArgs{Username: []byte("u"), Password: []byte("p")}
		b.Encrypt = func(context.Context, []byte) ([]byte, error) { return sealed, nil }
		msg, err := BuildSessionInput(ctx, b)
		require.NoError(t, err, name)
		_, _, err = workerssh.DecodeSessionInput(ctx, xorOpen, msg)
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), canary, name)
	}
}
