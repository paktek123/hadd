// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package cluster

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	nodee "github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/registration"
	"github.com/hashicorp/nodeenrollment/rotation"
	"github.com/hashicorp/nodeenrollment/storage/inmem"
	nodetls "github.com/hashicorp/nodeenrollment/tls"
	"github.com/hashicorp/nodeenrollment/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientCertificatesOnly(t *testing.T) {
	ctx := context.Background()
	storage, err := inmem.New(ctx)
	require.NoError(t, err)
	_, err = rotation.RotateRootCertificates(ctx, storage)
	require.NoError(t, err)

	// A registered worker, with the client certificate it is issued.
	nodeStorage, err := inmem.New(ctx)
	require.NoError(t, err)
	creds, err := types.NewNodeCredentials(ctx, nodeStorage)
	require.NoError(t, err)
	fetch, err := creds.CreateFetchNodeCredentialsRequest(ctx)
	require.NoError(t, err)
	node, err := registration.AuthorizeNode(ctx, storage, fetch)
	require.NoError(t, err)

	key, err := x509.ParsePKCS8PrivateKey(creds.CertificatePrivateKeyPkcs8)
	require.NoError(t, err)
	nonce := make([]byte, nodee.NonceSize)
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	sig, err := key.(crypto.Signer).Sign(rand.Reader, nonce, crypto.Hash(0))
	require.NoError(t, err)
	resp, err := nodetls.GenerateServerCertificates(ctx, storage, &types.GenerateServerCertificatesRequest{
		CertificatePublicKeyPkix: creds.CertificatePublicKeyPkix,
		Nonce:                    nonce,
		NonceSignature:           sig,
	})
	require.NoError(t, err)

	// The first root's certificates are the ones valid now.
	valid := func(der []byte) *x509.Certificate {
		c, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		if time.Now().Before(c.NotBefore) || time.Now().After(c.NotAfter) {
			return nil
		}
		return c
	}
	var client, server *x509.Certificate
	for _, b := range node.GetCertificateBundles() {
		if c := valid(b.GetCertificateDer()); c != nil {
			client = c
		}
	}
	for _, b := range resp.GetCertificateBundles() {
		if c := valid(b.GetCertificateDer()); c != nil {
			server = c
		}
	}
	require.NotNil(t, client)
	require.NotNil(t, server)

	accepts := func(t *testing.T, leaf *x509.Certificate, opt ...nodee.Option) error {
		t.Helper()
		conf, err := nodetls.ServerConfig(ctx, resp, opt...)
		require.NoError(t, err)
		return conf.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}})
	}

	assert.NoError(t, accepts(t, client, ClientCertificatesOnly()))
	assert.ErrorContains(t, accepts(t, server, ClientCertificatesOnly()), "incompatible key usage")
	// Without the option the library accepts it.
	assert.NoError(t, accepts(t, server))
}
