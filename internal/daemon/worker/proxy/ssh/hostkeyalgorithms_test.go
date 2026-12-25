// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh/hostkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// A target with several host keys, one of them certified, must present the
// one the policy can accept.
func TestHostKeyAlgorithmsSelectTheTrustedKey(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed, err := ssh.NewSignerFromKey(edPriv)
	require.NoError(t, err)
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 3072)
	require.NoError(t, err)
	rsaSigner, err := ssh.NewSignerFromKey(rsaPriv)
	require.NoError(t, err)
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ca, err := ssh.NewSignerFromKey(caPriv)
	require.NoError(t, err)

	cert := &ssh.Certificate{Key: ed.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"127.0.0.1"}, ValidBefore: ssh.CertTimeInfinity}
	require.NoError(t, cert.SignCert(rand.Reader, ca))
	certSigner, err := ssh.NewCertSigner(cert, ed)
	require.NoError(t, err)

	line := func(k ssh.PublicKey) string { return string(ssh.MarshalAuthorizedKey(k)) }
	for name, tt := range map[string]struct {
		policy  hostkey.Policy
		signers []ssh.Signer
	}{
		"host ca only":              {hostkey.Policy{HostCAs: []string{line(ca.PublicKey())}}, []ssh.Signer{ed, certSigner}},
		"pinned rsa beside ed25519": {hostkey.Policy{PinnedKeys: []string{line(rsaSigner.PublicKey())}}, []ssh.Signer{ed, rsaSigner}},
	} {
		t.Run(name, func(t *testing.T) {
			cb, err := hostkey.New(tt.policy)
			require.NoError(t, err)
			srv := &ssh.ServerConfig{NoClientAuth: true}
			for _, s := range tt.signers {
				srv.AddHostKey(s)
			}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer l.Close()
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_, _, _, _ = ssh.NewServerConn(c, srv)
			}()
			c, err := net.Dial("tcp", l.Addr().String())
			require.NoError(t, err)
			defer c.Close()
			_, _, _, err = ssh.NewClientConn(c, l.Addr().String(), &ssh.ClientConfig{
				User: "u", HostKeyCallback: cb, HostKeyAlgorithms: hostKeyAlgorithms(tt.policy),
			})
			assert.NoError(t, err)
		})
	}
}

// With host CAs and pinned keys together, a certificate from another CA is
// refused even though its plain key is pinned.
func TestHostKeyAlgorithmsRefuseCertificateFromAnotherCA(t *testing.T) {
	newSigner := func() ssh.Signer {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		s, err := ssh.NewSignerFromKey(priv)
		require.NoError(t, err)
		return s
	}
	host, trusted, other := newSigner(), newSigner(), newSigner()
	cert := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"127.0.0.1"}, ValidBefore: ssh.CertTimeInfinity}
	require.NoError(t, cert.SignCert(rand.Reader, other))
	certSigner, err := ssh.NewCertSigner(cert, host)
	require.NoError(t, err)

	policy := hostkey.Policy{
		HostCAs:    []string{string(ssh.MarshalAuthorizedKey(trusted.PublicKey()))},
		PinnedKeys: []string{string(ssh.MarshalAuthorizedKey(host.PublicKey()))},
	}
	cb, err := hostkey.New(policy)
	require.NoError(t, err)
	srv := &ssh.ServerConfig{NoClientAuth: true}
	srv.AddHostKey(host)
	srv.AddHostKey(certSigner)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _, _ = ssh.NewServerConn(c, srv)
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer c.Close()
	_, _, _, err = ssh.NewClientConn(c, l.Addr().String(), &ssh.ClientConfig{
		User: "u", HostKeyCallback: cb, HostKeyAlgorithms: hostKeyAlgorithms(policy),
	})
	assert.ErrorIs(t, err, hostkey.ErrHostKeyMismatch)
}

// A CA-only policy refuses a host that presents only a plain key.
func TestHostKeyAlgorithmsCAOnlyRefusesPlainKey(t *testing.T) {
	newSigner := func() ssh.Signer {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		s, err := ssh.NewSignerFromKey(priv)
		require.NoError(t, err)
		return s
	}
	host, ca := newSigner(), newSigner()
	policy := hostkey.Policy{HostCAs: []string{string(ssh.MarshalAuthorizedKey(ca.PublicKey()))}}
	cb, err := hostkey.New(policy)
	require.NoError(t, err)
	srv := &ssh.ServerConfig{NoClientAuth: true}
	srv.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _, _, _ = ssh.NewServerConn(c, srv)
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer c.Close()
	_, _, _, err = ssh.NewClientConn(c, l.Addr().String(), &ssh.ClientConfig{
		User: "u", HostKeyCallback: cb, HostKeyAlgorithms: hostKeyAlgorithms(policy),
	})
	assert.ErrorIs(t, err, hostkey.ErrHostKeyMismatch)
}
