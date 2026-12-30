// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"net"
	"testing"

	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/types"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	_ "github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/handler"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/selection"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// The registered worker handler accepts the input the controller builds, on the
// worker the credential was encrypted for and no other. The RDP protocol itself
// is covered by the tests of the worker's packages.
func TestRdpSessionInputAcceptedByWorker(t *testing.T) {
	ctx := httpAuditContext(t)
	storage, creds, keyId := e2eWorker(t, ctx)
	_, otherCreds, _ := e2eWorker(t, ctx)
	decrypt := func(c *types.NodeCredentials) proxy.DecryptFn {
		return func(ctx context.Context, from []byte, to proto.Message) error {
			return nodeenrollment.DecryptMessage(ctx, from, c, to)
		}
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	address := listener.Addr().String()

	sess := httpSession("")
	sess.Endpoint = "rdp://" + address
	sess.TargetId = "trdp_1234567890"
	sess.RdpUpstream = session.RdpUpstream{CaCertificate: fakeKubeCA(t), TlsServerName: "win.example.com", InjectsCredential: true}
	stored := httpPasswordCredential(t)
	src := rdpContext{
		recorded: func(context.Context, string) (bool, error) { return false, nil },
		credentials: func(context.Context, string) ([]session.Credential, error) {
			return []session.Credential{append(session.Credential(nil), stored...)}, nil
		},
		encrypt: func(ctx context.Context, _ string, c *pbs.RdpInjectedCredential) ([]byte, error) {
			info, err := types.LoadNodeInformation(ctx, storage, keyId)
			if err != nil {
				return nil, err
			}
			return nodeenrollment.EncryptMessage(ctx, c, info)
		},
	}
	req := &pbs.AuthorizeConnectionRequest{SessionId: sess.PublicId, WorkerId: "w_1"}
	pc, err := newRdpProtocolContext(sess, src, plainRelayFallback(noProtocolContext))(ctx, nil, nil, nil, req, nil, httpConnection, nil)
	require.NoError(t, err)
	assert.NotContains(t, string(pc.GetValue()), httpPassword)

	handler, err := selection.Handler(selection.Input{ProtocolContext: pc, Endpoint: sess.Endpoint})
	require.NoError(t, err)
	dialer, err := proxy.NewProxyDialer(ctx, func(...proxy.Option) (net.Conn, error) {
		return net.Dial("tcp", address)
	})
	require.NoError(t, err)

	_, refused := net.Pipe()
	_, err = handler(ctx, ctx, decrypt(otherCreds), refused, dialer, httpConnection, pc, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), httpPassword)

	client, server := net.Pipe()
	defer client.Close()
	dataCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	run, err := handler(ctx, dataCtx, decrypt(creds), server, dialer, httpConnection, pc, nil)
	require.NoError(t, err)
	assert.NotNil(t, run)
}
