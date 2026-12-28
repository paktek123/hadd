// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package hostkey

import (
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestHostCertWithoutPrincipalsIsRefused(t *testing.T) {
	ca, host := newSigner(t), newSigner(t)
	cb, err := New(Policy{HostCAs: []string{authorized(ca)}})
	require.NoError(t, err)
	cert := hostCertNoPrincipals(t, ca, host)
	err = cb("target.example.com:22", &net.TCPAddr{}, cert)
	assert.ErrorIs(t, err, ErrHostKeyMismatch)
}

// hostCertNoPrincipals returns a validly signed host certificate without
// principals. SignCert refuses to make one, but a server can still send it.
func hostCertNoPrincipals(t *testing.T, ca, host ssh.Signer) *ssh.Certificate {
	t.Helper()
	c := &ssh.Certificate{
		Nonce:        make([]byte, 32),
		Key:          host.PublicKey(),
		SignatureKey: ca.PublicKey(),
		CertType:     ssh.HostCert,
		ValidAfter:   uint64(time.Now().Add(-time.Hour).Unix()),
		ValidBefore:  uint64(time.Now().Add(time.Hour).Unix()),
	}
	// The signed bytes are the certificate without the signature field, which
	// marshals as an empty string of four bytes.
	b := c.Marshal()
	sig, err := ca.Sign(rand.Reader, b[:len(b)-4])
	require.NoError(t, err)
	c.Signature = sig
	require.NoError(t, ca.PublicKey().Verify(b[:len(b)-4], sig))
	return c
}
