// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package cluster

import (
	"context"
	"crypto"
	"crypto/rand"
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
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestGenerateServerCertificates(t *testing.T) {
	ctx := context.Background()
	storage, err := inmem.New(ctx)
	require.NoError(t, err)
	_, err = rotation.RotateRootCertificates(ctx, storage)
	require.NoError(t, err)
	roots, err := types.LoadRootCertificates(ctx, storage)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	for _, r := range []*types.RootCertificate{roots.Current, roots.Next} {
		c, _, err := r.SigningParams(ctx)
		require.NoError(t, err)
		pool.AddCert(c)
	}

	// A registered worker.
	nodeStorage, err := inmem.New(ctx)
	require.NoError(t, err)
	creds, err := types.NewNodeCredentials(ctx, nodeStorage)
	require.NoError(t, err)
	fetch, err := creds.CreateFetchNodeCredentialsRequest(ctx)
	require.NoError(t, err)
	_, err = registration.AuthorizeNode(ctx, storage, fetch)
	require.NoError(t, err)

	key, err := x509.ParsePKCS8PrivateKey(creds.CertificatePrivateKeyPkcs8)
	require.NoError(t, err)
	nonce := make([]byte, nodee.NonceSize)
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	sig, err := key.(crypto.Signer).Sign(rand.Reader, nonce, crypto.Hash(0))
	require.NoError(t, err)
	signed := &types.GenerateServerCertificatesRequest{
		CertificatePublicKeyPkix: creds.CertificatePublicKeyPkix,
		Nonce:                    nonce,
		NonceSignature:           sig,
		CommonName:               "chosen.example.com",
	}

	chainsToRoots := func(t *testing.T, resp *types.GenerateServerCertificatesResponse) []bool {
		t.Helper()
		var got []bool
		for _, b := range resp.GetCertificateBundles() {
			leaf, err := x509.ParseCertificate(b.GetCertificateDer())
			require.NoError(t, err)
			_, err = leaf.Verify(x509.VerifyOptions{
				Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				// The next root's certificate is not valid yet.
				CurrentTime: leaf.NotBefore.Add(time.Minute),
			})
			got = append(got, err == nil)
		}
		return got
	}

	t.Run("signed by a registered worker", func(t *testing.T) {
		resp, err := GenerateServerCertificates(ctx, storage, signed)
		require.NoError(t, err)
		assert.Equal(t, []bool{true, true}, chainsToRoots(t, resp))
		for _, b := range resp.GetCertificateBundles() {
			leaf, err := x509.ParseCertificate(b.GetCertificateDer())
			require.NoError(t, err)
			assert.NotContains(t, leaf.DNSNames, "chosen.example.com")
		}
		assert.Equal(t, "chosen.example.com", signed.CommonName, "the request is not changed")
	})

	badSignature := proto.Clone(signed).(*types.GenerateServerCertificatesRequest)
	badSignature.NonceSignature = make([]byte, len(sig))
	t.Run("signature does not verify", func(t *testing.T) {
		_, err := GenerateServerCertificates(ctx, storage, badSignature)
		require.Error(t, err)
		named := proto.Clone(badSignature).(*types.GenerateServerCertificatesRequest)
		named.NodeId = "w_1234567890"
		_, err = GenerateServerCertificates(ctx, storage, named)
		require.ErrorContains(t, err, "node id")
	})

	t.Run("skips verification", func(t *testing.T) {
		state, err := structpb.NewStruct(map[string]any{"worker_id": "w_1234567890"})
		require.NoError(t, err)
		stateBytes, err := proto.Marshal(state)
		require.NoError(t, err)
		resp, err := GenerateServerCertificates(ctx, storage, &types.GenerateServerCertificatesRequest{
			SkipVerification:         true,
			CertificatePublicKeyPkix: creds.CertificatePublicKeyPkix,
			CommonName:               nodee.CommonDnsName,
			ClientState:              stateBytes,
		}, nodee.WithServerName(nodee.CommonDnsName))
		require.NoError(t, err)
		assert.Equal(t, []bool{false, false}, chainsToRoots(t, resp))
		assert.Nil(t, resp.GetClientState())
		// An enrolling worker's connection can still be answered with them.
		_, err = nodetls.ServerConfig(ctx, resp, nodee.WithServerName(nodee.CommonDnsName))
		require.NoError(t, err)
	})
}
