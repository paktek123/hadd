// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/db/timestamp"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestKubernetesInjectedContext(t *testing.T) {
	ctx := context.Background()
	sess := &session.Session{PublicId: "s_1", ExpirationTime: &timestamp.Timestamp{Timestamp: timestamppb.New(time.Now().Add(time.Hour))}}
	relay := func(context.Context, *session.Repository, *server.Repository, common.WorkerAuthRepoStorageFactory, *pbs.AuthorizeConnectionRequest, []string, string, intglobals.ControllerExtension) (*anypb.Any, error) {
		return anypb.New(&pbs.KubernetesSessionInput{SessionId: "s_1", ConnectionId: "sc_1"})
	}
	token := func() session.Credential {
		raw, err := proto.Marshal(&pbs.Credential{Credential: &pbs.Credential_BearerToken{BearerToken: &pbs.BearerToken{Token: "canary-token"}}})
		require.NoError(t, err)
		return raw
	}
	stored := func(creds ...func() session.Credential) kubeInjectionContext {
		return kubeInjectionContext{
			credentials: func(context.Context, string) ([]session.Credential, error) {
				var out []session.Credential
				for _, c := range creds {
					out = append(out, c())
				}
				return out, nil
			},
			encrypt: func(_ context.Context, workerId string, c *pbs.KubernetesInjectedCredential) ([]byte, error) {
				assert.Equal(t, "w_1", workerId)
				assert.Equal(t, "canary-token", c.GetToken())
				return []byte("sealed"), nil
			},
		}
	}
	call := func(relay KubernetesProtocolContextFunc, src kubeInjectionContext) (*anypb.Any, error) {
		return newKubernetesInjectedContext(sess, relay, src)(ctx, nil, nil, nil,
			&pbs.AuthorizeConnectionRequest{SessionId: "s_1", WorkerId: "w_1"}, nil, "sc_1", nil)
	}

	pc, err := call(relay, stored(token))
	require.NoError(t, err)
	in := &pbs.KubernetesInjectedSessionInput{}
	require.NoError(t, pc.UnmarshalTo(in))
	assert.Equal(t, "sc_1", in.GetSession().GetConnectionId())
	assert.Equal(t, []byte("sealed"), in.GetInjectedCredential())
	assert.NotNil(t, in.GetExpiration())

	password := func() session.Credential {
		raw, err := proto.Marshal(&pbs.Credential{Credential: &pbs.Credential_UsernamePassword{UsernamePassword: &pbs.UsernamePassword{Username: "u", Password: "p"}}})
		require.NoError(t, err)
		return raw
	}
	failing := stored(token)
	failing.encrypt = func(context.Context, string, *pbs.KubernetesInjectedCredential) ([]byte, error) {
		return nil, errors.New("canary-token")
	}
	leaking := stored(token)
	leaking.encrypt = func(context.Context, string, *pbs.KubernetesInjectedCredential) ([]byte, error) {
		return []byte("canary-token"), nil
	}
	refusingRelay := NewKubernetesProtocolContext(nil)
	for name, tc := range map[string]struct {
		relay KubernetesProtocolContextFunc
		src   kubeInjectionContext
	}{
		"no credential":      {relay, stored()},
		"two credentials":    {relay, stored(token, token)},
		"not a token":        {relay, stored(password)},
		"encryption fails":   {relay, failing},
		"not encrypted":      {relay, leaking},
		"no target settings": {refusingRelay, stored(token)},
	} {
		pc, err := call(tc.relay, tc.src)
		require.Error(t, err, name)
		assert.Nil(t, pc, name)
		assert.NotContains(t, err.Error(), "canary", name)
	}
}

func TestKubernetesInjectedContextClientCertificate(t *testing.T) {
	ctx := context.Background()
	sess := &session.Session{PublicId: "s_1", ExpirationTime: &timestamp.Timestamp{Timestamp: timestamppb.New(time.Now().Add(time.Hour))}}
	relay := func(context.Context, *session.Repository, *server.Repository, common.WorkerAuthRepoStorageFactory, *pbs.AuthorizeConnectionRequest, []string, string, intglobals.ControllerExtension) (*anypb.Any, error) {
		return anypb.New(&pbs.KubernetesSessionInput{SessionId: "s_1", ConnectionId: "sc_1"})
	}
	call := func(cert, key string, sealed []byte) (*anypb.Any, error) {
		src := kubeInjectionContext{
			credentials: func(context.Context, string) ([]session.Credential, error) {
				raw, err := proto.Marshal(&pbs.Credential{Credential: &pbs.Credential_ClientCertificate{
					ClientCertificate: &pbs.ClientCertificate{Certificate: cert, PrivateKey: key},
				}})
				return []session.Credential{raw}, err
			},
			encrypt: func(_ context.Context, _ string, c *pbs.KubernetesInjectedCredential) ([]byte, error) {
				assert.Empty(t, c.GetToken())
				assert.Equal(t, cert, c.GetClientCertificate())
				assert.Equal(t, key, c.GetClientKey())
				return sealed, nil
			},
		}
		return newKubernetesInjectedContext(sess, relay, src)(ctx, nil, nil, nil,
			&pbs.AuthorizeConnectionRequest{SessionId: "s_1", WorkerId: "w_1"}, nil, "sc_1", nil)
	}

	pc, err := call("fake-certificate", "fake-client-key", []byte("sealed"))
	require.NoError(t, err)
	require.NoError(t, pc.UnmarshalTo(&pbs.KubernetesInjectedSessionInput{}))

	_, err = call("fake-certificate", "fake-client-key", []byte("xxfake-client-keyxx"))
	assert.Error(t, err, "a ciphertext holding the key is refused")
	_, err = call("fake-certificate", "", []byte("sealed"))
	assert.Error(t, err, "half a pair is refused")
}
