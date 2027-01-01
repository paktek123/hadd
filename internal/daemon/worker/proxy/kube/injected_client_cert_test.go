// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testClientPair returns the PEM pair of a throwaway client certificate.
func testClientPair(t *testing.T) (certPEM, keyPEM, der []byte) {
	t.Helper()
	der, key := testSessionCert(t)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), der
}

func TestInjectorPresentsTheClientCertificate(t *testing.T) {
	certPEM, keyPEM, clientDer := testClientPair(t)
	var presented []byte
	var authorization string
	api := &apiServer{Server: httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) > 0 {
			presented = r.TLS.PeerCertificates[0].Raw
		}
		authorization = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "ok")
	}))}
	// The server lists no authority the certificate chains to.
	api.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, ClientCAs: x509.NewCertPool()}
	api.StartTLS()
	t.Cleanup(api.Close)

	der, key := testSessionCert(t)
	conn := startInjector(t, api, der, key, func(c *injectedConfig) {
		c.Token, c.ClientCertificate, c.ClientKey = "", certPEM, keyPEM
	})
	req, err := http.NewRequest(http.MethodGet, "https://"+testSessionId+"/api/v1/pods", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer the-clients-own")
	res, err := clientFor(conn, clientTls(t, der, key)).Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	assert.Equal(t, http.StatusOK, res.StatusCode)
	_, _ = io.ReadAll(res.Body)
	assert.Equal(t, clientDer, presented)
	assert.Empty(t, authorization)
}

func TestNewInjectorRefusesBadClientCertificates(t *testing.T) {
	certPEM, keyPEM, _ := testClientPair(t)
	_, otherKey, _ := testClientPair(t)
	api := newApiServer(t)
	der, key := testSessionCert(t)
	for name, change := range map[string]func(*injectedConfig){
		"no credential":   func(c *injectedConfig) { c.Token = "" },
		"token and pair":  func(c *injectedConfig) { c.ClientCertificate, c.ClientKey = certPEM, keyPEM },
		"no key":          func(c *injectedConfig) { c.Token, c.ClientCertificate = "", certPEM },
		"no certificate":  func(c *injectedConfig) { c.Token, c.ClientKey = "", keyPEM },
		"mismatched pair": func(c *injectedConfig) { c.Token, c.ClientCertificate, c.ClientKey = "", certPEM, otherKey },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := injectedConfig{
				Config: Config{
					Address:    api.Listener.Addr().String(),
					CAPEM:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}),
					ServerName: "example.com",
				},
				Certificate: der,
				PrivateKey:  key,
				Token:       "injected-token",
			}
			cfg.Expiration = time.Now().Add(time.Hour)
			cfg.Dial = func(context.Context) (net.Conn, error) { return nil, io.EOF }
			change(&cfg)
			_, err := newInjector(cfg)
			assert.Error(t, err)
		})
	}
}
