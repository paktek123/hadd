// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"errors"
	"strings"
	"testing"

	workerssh "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// xorSeal is a reversible stand-in for encryption to the worker.
func xorSeal(_ context.Context, in []byte) ([]byte, error) {
	out := make([]byte, len(in))
	for i, b := range in {
		out[i] = b ^ 0x5a
	}
	return out, nil
}

func xorOpen(ctx context.Context, from []byte, to proto.Message) error {
	plain, _ := xorSeal(ctx, from)
	return proto.Unmarshal(plain, to)
}

func TestBuildSessionInput_InjectedCredential(t *testing.T) {
	ctx := context.Background()
	const canary = "CANARYSECRETVALUE"

	t.Run("password round trips through the worker decoder", func(t *testing.T) {
		a := validArgs(t)
		password := []byte(canary)
		a.InjectedCredential = &InjectedCredentialArgs{Username: []byte("deploy"), Password: password}
		a.Encrypt = xorSeal
		msg, err := BuildSessionInput(ctx, a)
		require.NoError(t, err)
		cfg, _, err := workerssh.DecodeSessionInput(ctx, xorOpen, msg)
		require.NoError(t, err)
		assert.Equal(t, "deploy", cfg.Credential.Username)
		assert.Equal(t, canary, cfg.Credential.Password)
		assert.Equal(t, make([]byte, len(canary)), password, "plaintext must be zeroed")
	})

	t.Run("private key round trips", func(t *testing.T) {
		a := validArgs(t)
		a.InjectedCredential = &InjectedCredentialArgs{Username: []byte("deploy"), PrivateKey: []byte("fake-key"), Passphrase: []byte("fake-pass")}
		a.Encrypt = xorSeal
		msg, err := BuildSessionInput(ctx, a)
		require.NoError(t, err)
		cfg, _, err := workerssh.DecodeSessionInput(ctx, xorOpen, msg)
		require.NoError(t, err)
		assert.Equal(t, []byte("fake-key"), cfg.Credential.PrivateKey)
		assert.Equal(t, []byte("fake-pass"), cfg.Credential.Passphrase)
	})

	t.Run("only the ciphertext travels and the plaintext buffer is zeroed", func(t *testing.T) {
		a := validArgs(t)
		a.InjectedCredential = &InjectedCredentialArgs{Username: []byte("deploy"), Password: []byte(canary)}
		var seen []byte
		a.Encrypt = func(_ context.Context, p []byte) ([]byte, error) {
			seen = p
			return []byte("ciphertext"), nil
		}
		msg, err := BuildSessionInput(ctx, a)
		require.NoError(t, err)
		assert.NotContains(t, string(msg.GetValue()), canary)
		in := &services.SshSessionInput{}
		require.NoError(t, msg.UnmarshalTo(in))
		assert.Equal(t, []byte("ciphertext"), in.GetInjectedCredential())
		assert.Equal(t, make([]byte, len(seen)), seen)
	})

	cred := func() *InjectedCredentialArgs {
		return &InjectedCredentialArgs{Username: []byte("deploy"), Password: []byte(canary)}
	}
	for name, mod := range map[string]func(*SessionInputArgs){
		"no host key policy": func(a *SessionInputArgs) { a.PinnedHostKeys, a.HostCAs = nil, nil },
		"no encrypt":         func(a *SessionInputArgs) { a.Encrypt = nil },
		"encrypt fails": func(a *SessionInputArgs) {
			a.Encrypt = func(_ context.Context, p []byte) ([]byte, error) { return nil, errors.New("boom " + string(p)) }
		},
		"empty ciphertext": func(a *SessionInputArgs) {
			a.Encrypt = func(context.Context, []byte) ([]byte, error) { return nil, nil }
		},
		"plaintext returned": func(a *SessionInputArgs) {
			a.Encrypt = func(_ context.Context, p []byte) ([]byte, error) { return p, nil }
		},
		"oversized ciphertext": func(a *SessionInputArgs) {
			a.Encrypt = func(context.Context, []byte) ([]byte, error) { return make([]byte, maxInjectedCredentialLength+1), nil }
		},
		"empty username":   func(a *SessionInputArgs) { a.InjectedCredential.Username = nil },
		"no secret":        func(a *SessionInputArgs) { a.InjectedCredential.Password = nil },
		"both secrets":     func(a *SessionInputArgs) { a.InjectedCredential.PrivateKey = []byte("fake-key") },
		"stray passphrase": func(a *SessionInputArgs) { a.InjectedCredential.Passphrase = []byte("fake-pass") },
		"oversized password": func(a *SessionInputArgs) {
			a.InjectedCredential.Password = []byte(strings.Repeat("p", maxInjectedCredentialFieldLength+1))
		},
		"oversized key": func(a *SessionInputArgs) {
			a.InjectedCredential.Password = nil
			a.InjectedCredential.PrivateKey = make([]byte, maxInjectedPrivateKeyLength+1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := validArgs(t)
			a.InjectedCredential, a.Encrypt = cred(), xorSeal
			mod(&a)
			msg, err := BuildSessionInput(ctx, a)
			require.Error(t, err)
			assert.Nil(t, msg)
			assert.NotContains(t, err.Error(), canary)
			for _, b := range [][]byte{a.InjectedCredential.Password, a.InjectedCredential.PrivateKey} {
				assert.Equal(t, make([]byte, len(b)), append([]byte{}, b...))
			}
		})
	}
}
