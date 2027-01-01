// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	serverpb "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestKubernetesClientCertificate(t *testing.T) {
	pair := func() (string, string) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "test"},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
		require.NoError(t, err)
		pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
		require.NoError(t, err)
		enc := func(kind string, b []byte) string {
			return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
		}
		return enc("CERTIFICATE", der), enc("PRIVATE KEY", pkcs8)
	}
	cert, key := pair()
	_, otherKey := pair()

	data, handled, err := kubernetesClientCertificate(map[string]any{"client-certificate-data": cert, "client-key-data": key})
	require.NoError(t, err)
	require.True(t, handled)
	got := &serverpb.Credential{}
	require.NoError(t, proto.Unmarshal(data, got))
	assert.Contains(t, got.GetClientCertificate().GetCertificate(), "BEGIN CERTIFICATE")
	assert.Contains(t, got.GetClientCertificate().GetPrivateKey(), "PRIVATE KEY")

	_, handled, err = kubernetesClientCertificate(map[string]any{"token": "fake"})
	require.NoError(t, err)
	assert.False(t, handled, "a token credential is left to the bearer token path")

	for name, secret := range map[string]map[string]any{
		"with a token":    {"token": "fake", "client-certificate-data": cert, "client-key-data": key},
		"no key":          {"client-certificate-data": cert},
		"no certificate":  {"client-key-data": key},
		"not a string":    {"client-certificate-data": 1, "client-key-data": key},
		"not base64":      {"client-certificate-data": "!", "client-key-data": key},
		"not a key":       {"client-certificate-data": cert, "client-key-data": base64.StdEncoding.EncodeToString([]byte("canary"))},
		"mismatched":      {"client-certificate-data": cert, "client-key-data": otherKey},
		"key as the cert": {"client-certificate-data": key, "client-key-data": key},
	} {
		t.Run(name, func(t *testing.T) {
			data, handled, err := kubernetesClientCertificate(secret)
			assert.True(t, handled)
			assert.Nil(t, data)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "canary")
			assert.NotContains(t, err.Error(), key)
		})
	}
}
