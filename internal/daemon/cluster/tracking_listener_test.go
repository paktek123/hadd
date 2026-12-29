// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"

	nodee "github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/protocol"
	"github.com/paktek123/hadd/version"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

type oneConnListener struct {
	net.Listener
	conn net.Conn
}

func (l *oneConnListener) Accept() (net.Conn, error) { return l.conn, nil }

// A connection is tracked by its key, whatever worker id the worker states.
func TestTrackingListenerTracksByKey(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		SubjectKeyId: pkix,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Minute),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	server := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert})
	client := tls.Client(b, &tls.Config{Certificates: []tls.Certificate{cert}, InsecureSkipVerify: true})
	done := make(chan error, 1)
	go func() {
		err := client.Handshake()
		done <- err
		// Read the server's session tickets so that it is not blocked.
		if err == nil {
			_, _ = client.Read(make([]byte, 1))
		}
	}()
	require.NoError(t, server.Handshake())
	require.NoError(t, <-done)

	state, err := structpb.NewStruct(map[string]any{
		"worker_id":        "w_1234567890",
		"boundary_version": version.Get().FullVersionNumber(false),
	})
	require.NoError(t, err)
	conn, err := protocol.NewConn(server, nodee.WithState(state))
	require.NoError(t, err)

	dsm := NewDownstreamManager()
	ln, err := NewTrackingListener(ctx, &oneConnListener{conn: conn}, dsm, "test")
	require.NoError(t, err)
	_, err = ln.Accept()
	require.NoError(t, err)

	keyId, err := nodee.KeyIdFromPkix(pkix)
	require.NoError(t, err)
	assert.Empty(t, dsm.Connected().WorkerIds())
	assert.Equal(t, []string{keyId}, dsm.Connected().UnmappedKeyIds())
}

// A key is tracked by the worker id that the controller gives for it.
func TestMapUnmappedKeyIds(t *testing.T) {
	dsm := NewDownstreamManager()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	dsm.addConnection("key", a)

	dsm.Connected().MapUnmappedKeyIds(map[string]string{"key": "w_1", "not-connected": "w_2"})
	st := dsm.Connected()
	assert.Equal(t, []string{"w_1"}, st.WorkerIds())
	assert.Empty(t, st.UnmappedKeyIds())
	assert.NotContains(t, dsm.keyToWorkerId, "not-connected")

	// The connection stays when its key is no longer known.
	st.DisconnectMissingUnmappedKeyIds(nil)
	assert.Equal(t, []string{"w_1"}, dsm.Connected().WorkerIds())
	// It is closed when the worker is gone.
	st.DisconnectMissingWorkers(nil)
	assert.Empty(t, dsm.Connected().WorkerIds())
}
