// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testKeyPair writes a certificate for 127.0.0.1 and its key.
func testKeyPair(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "worker"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDer, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	certPem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certFile, certPem, 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer}), 0o600))
	pool = x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(certPem))
	return certFile, keyFile, pool
}

func TestNewWebListenerRequiresEverySetting(t *testing.T) {
	certFile, keyFile, _ := testKeyPair(t)
	handler := http.NotFoundHandler()
	good := WebConfig{ListenAddress: "127.0.0.1:0", PublicAddress: "worker:9203", TLSCertFile: certFile, TLSKeyFile: keyFile}
	_, err := NewWebListener(good, handler)
	require.NoError(t, err)
	_, err = NewWebListener(good, nil)
	assert.Error(t, err)
	for name, change := range map[string]func(*WebConfig){
		"no listen address": func(c *WebConfig) { c.ListenAddress = "" },
		"no public address": func(c *WebConfig) { c.PublicAddress = "" },
		"public url":        func(c *WebConfig) { c.PublicAddress = "https://worker:9203" },
		"no certificate":    func(c *WebConfig) { c.TLSCertFile = "" },
		"no key":            func(c *WebConfig) { c.TLSKeyFile = "" },
		"wrong key":         func(c *WebConfig) { c.TLSKeyFile = certFile },
	} {
		cfg := good
		change(&cfg)
		_, err := NewWebListener(cfg, handler)
		assert.Error(t, err, name)
	}
}

func TestWebListener(t *testing.T) {
	certFile, keyFile, pool := testKeyPair(t)
	l, err := NewWebListener(WebConfig{ListenAddress: "127.0.0.1:0", PublicAddress: "worker:9203", TLSCertFile: certFile, TLSKeyFile: keyFile},
		http.HandlerFunc(func(wr http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(wr, r.Proto) }))
	require.NoError(t, err)
	assert.Empty(t, l.PublicAddress(), "nothing is reported before it listens")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	l.server.ErrorLog = log.New(io.Discard, "", 0)
	l.serve(ln)
	t.Cleanup(func() { _ = l.Close() })
	assert.Equal(t, "worker:9203", l.PublicAddress())

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: true}}
	get := func() (string, error) {
		resp, err := client.Get("https://" + ln.Addr().String())
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	// More requests than the limit: each connection is let go of when done.
	for range 2 * maxWebConnsPerAddress {
		proto, err := get()
		require.NoError(t, err)
		require.Equal(t, "HTTP/1.1", proto)
	}

	// Connections that send nothing fill the limit of the address.
	var held []net.Conn
	for range maxWebConnsPerAddress {
		c, err := net.Dial("tcp", ln.Addr().String())
		require.NoError(t, err)
		held = append(held, c)
	}
	require.Eventually(t, func() bool { _, err := get(); return err != nil }, 3*time.Second, 50*time.Millisecond)
	for _, c := range held {
		require.NoError(t, c.Close())
	}
	require.Eventually(t, func() bool { _, err := get(); return err == nil }, 3*time.Second, 50*time.Millisecond)

	require.NoError(t, l.Close())
	assert.Empty(t, l.PublicAddress())
	_, err = get()
	assert.Error(t, err)
}
