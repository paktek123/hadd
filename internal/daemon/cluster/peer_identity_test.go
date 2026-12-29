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
	"github.com/hashicorp/nodeenrollment/rotation"
	"github.com/hashicorp/nodeenrollment/storage/inmem"
	nodetls "github.com/hashicorp/nodeenrollment/tls"
	"github.com/hashicorp/nodeenrollment/types"
	"github.com/paktek123/hadd/version"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type oneConnListener struct {
	net.Listener
	conn net.Conn
}

func (l oneConnListener) Accept() (net.Conn, error) { return l.conn, nil }

// acceptedConn returns the server side of a handshake in which the client
// presented cert.
func acceptedConn(t *testing.T, cert tls.Certificate) *protocol.Conn {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()

	done := make(chan error, 1)
	go func() {
		c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{
			Certificates:       []tls.Certificate{cert},
			InsecureSkipVerify: true,
		})
		if err == nil {
			t.Cleanup(func() { _ = c.Close() })
		}
		done <- err
	}()

	raw, err := l.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	server := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert})
	require.NoError(t, server.Handshake())
	require.NoError(t, <-done)

	state, err := (&WorkerConnectionInfo{
		WorkerId:        "w_1234567890",
		BoundaryVersion: version.Get().FullVersionNumber(false),
	}).AsConnectionStateStruct()
	require.NoError(t, err)
	conn, err := protocol.NewConn(server, nodee.WithState(state))
	require.NoError(t, err)
	return conn
}

func TestWorkerCertificateNamesItsOwnKey(t *testing.T) {
	ctx := context.Background()
	storage, err := inmem.New(ctx)
	require.NoError(t, err)
	_, err = rotation.RotateRootCertificates(ctx, storage)
	require.NoError(t, err)
	roots, err := types.LoadRootCertificates(ctx, storage)
	require.NoError(t, err)
	rootCert, signer, err := roots.Current.SigningParams(ctx)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	otherPkix, err := x509.MarshalPKIXPublicKey(otherPub)
	require.NoError(t, err)

	// own is signed by the root as a registered worker's certificate is.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SubjectKeyId: pkix,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}, rootCert, pub, signer)
	require.NoError(t, err)
	own := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	// differs is signed by the root, but its subject key id is another key.
	resp, err := nodetls.GenerateServerCertificates(ctx, storage, &types.GenerateServerCertificatesRequest{
		SkipVerification:         true,
		CertificatePublicKeyPkix: otherPkix,
	})
	require.NoError(t, err)
	key, err := x509.ParsePKCS8PrivateKey(resp.GetCertificatePrivateKeyPkcs8())
	require.NoError(t, err)
	differs := tls.Certificate{Certificate: [][]byte{resp.GetCertificateBundles()[0].GetCertificateDer()}, PrivateKey: key}
	leaf, err := x509.ParseCertificate(differs.Certificate[0])
	require.NoError(t, err)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}})
	require.NoError(t, err, "the certificate chains to the root")
	require.Equal(t, otherPkix, leaf.SubjectKeyId)

	ownKeyId, err := nodee.KeyIdFromPkix(pkix)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		cert  tls.Certificate
		keyId string
	}{
		"own key":     {own, ownKeyId},
		"another key": {differs, ""},
	} {
		t.Run(name, func(t *testing.T) {
			conn := acceptedConn(t, tc.cert)
			assert.Equal(t, tc.keyId, connectionKeyId(conn))

			dsm := NewDownstreamManager()
			l, err := NewTrackingListener(ctx, oneConnListener{conn: acceptedConn(t, tc.cert)}, dsm, "test")
			require.NoError(t, err)
			got, err := l.Accept()
			require.NoError(t, err)
			tracked := dsm.Connected().AllKeyIds()
			if tc.keyId != "" {
				assert.Equal(t, []string{tc.keyId}, tracked)
				return
			}
			assert.Empty(t, tracked)
			assert.Empty(t, dsm.Connected().WorkerIds())
			_, err = got.Write([]byte("x"))
			assert.Error(t, err, "the connection is closed")
		})
	}
}
