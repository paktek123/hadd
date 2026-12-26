// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Nothing but certificates may be stored in the non-secret trust field.
func TestValidateCACertificateRefusesExtraData(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	ctx := context.Background()

	assert.NoError(t, validateCACertificate(ctx, cert+"\n"+cert))
	for name, in := range map[string]string{
		"text before":   "password=password\n" + cert,
		"text between":  cert + "token=token\n" + cert,
		"broken block":  "-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n" + cert,
		"broken second": cert + "-----BEGIN CERTIFICATE-----\nc2VjcmV0\n" + cert,
		"pem header":    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Token": "token"}, Bytes: der})),
	} {
		assert.Error(t, validateCACertificate(ctx, in), name)
	}
}
